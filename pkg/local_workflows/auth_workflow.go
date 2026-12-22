package localworkflows

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/spf13/pflag"

	"github.com/snyk/go-application-framework/internal/authstdin"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/ui"
	pgk_utils "github.com/snyk/go-application-framework/pkg/utils"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

const (
	workflowNameAuth  = "auth"
	headlessFlag      = "headless"
	AuthTypeParameter = "auth-type"
	stdinFlag         = "stdin"
)

var authTypeDescription = fmt.Sprint("Authentication type (", auth.AUTH_TYPE_TOKEN, ", ", auth.AUTH_TYPE_OAUTH, ")")

const templateConsoleMessage = `
Now redirecting you to our auth page, go ahead and log in,
and once the auth is complete, return to this prompt and you'll
be ready to start using snyk.

If you can't wait use this url:
%s
`

// define a new workflow identifier for this workflow
var WORKFLOWID_AUTH workflow.Identifier = workflow.NewWorkflowIdentifier(workflowNameAuth)
var ConfigurationNewAuthenticationToken = "internal_new_snyk_token"

// InitAuth initializes the auth workflow before registering it with the engine.
func InitAuth(engine workflow.Engine) error {
	return initAuth(engine, os.Stdin)
}

func initAuth(engine workflow.Engine, stdin *os.File) error {
	config := pflag.NewFlagSet(workflowNameAuth, pflag.ExitOnError)
	config.String(AuthTypeParameter, "", authTypeDescription)
	config.Bool(headlessFlag, false, "Enable headless OAuth authentication")
	config.String(auth.PARAMETER_CLIENT_SECRET, "", "Client Credential Grant, client secret")
	config.String(auth.PARAMETER_CLIENT_ID, "", "Client Credential Grant, client id")
	config.Bool(stdinFlag, false, "Read the secret (PAT, client secret or private key) from stdin")

	_, err := engine.Register(WORKFLOWID_AUTH, workflow.ConfigurationOptionsFromFlagset(config), func(invocationCtx workflow.InvocationContext, input []workflow.Data) ([]workflow.Data, error) {
		return authEntryPoint(invocationCtx, input, stdin)
	})
	return err
}

func OpenBrowser(authUrl string) {
	fmt.Println(fmt.Sprintf(templateConsoleMessage, authUrl))
	auth.OpenBrowser(authUrl)
}

// authEntryPoint is the entry point for the auth workflow.
func authEntryPoint(invocationCtx workflow.InvocationContext, _ []workflow.Data, stdin *os.File) (_ []workflow.Data, err error) {
	// get necessary objects from invocation context
	config := invocationCtx.GetConfiguration()
	logger := invocationCtx.GetEnhancedLogger()
	engine := invocationCtx.GetEngine()
	globalConfig := engine.GetConfiguration()

	// cache always interferes with auth
	globalConfig.ClearCache()

	// make sure the updated environment is forwarded to global config
	defer globalConfig.ClearCache()

	httpClient := invocationCtx.GetNetworkAccess().GetUnauthorizedHttpClient()
	authenticatorOpts := []auth.OAuth2AuthenticatorOption{
		auth.WithHttpClient(httpClient),
		auth.WithOpenBrowserFunc(OpenBrowser),
		auth.WithShutdownServerFunc(auth.ShutdownServer),
		auth.WithLogger(logger),
	}

	// The grant type is fixed when the authenticator is built.
	if err = resolveSecret(config, stdin); err != nil {
		return nil, err
	}

	newAuthenticator := func(loginConfig configuration.Configuration) auth.Authenticator {
		return auth.NewOAuth2AuthenticatorWithOpts(loginConfig, authenticatorOpts...)
	}

	err = AuthEntryPointDI(invocationCtx, logger, engine, newAuthenticator)
	return nil, err
}

// resolveSecret makes the secret given as the argument, which the host passes in
// ConfigurationNewAuthenticationToken, or on stdin the client secret.
func resolveSecret(config configuration.Configuration, stdin *os.File) error {
	fromStdin := config.GetBool(stdinFlag)
	inArgument := config.GetString(ConfigurationNewAuthenticationToken) != ""
	// Before the alternative key below, which IsSet follows.
	inClientSecret := config.IsSet(auth.PARAMETER_CLIENT_SECRET)
	switch {
	case fromStdin && inArgument:
		return cli.NewInvalidFlagOptionError(fmt.Sprintf("the secret is given both with --%s and as an argument; give it in only one of them", stdinFlag))
	case fromStdin && inClientSecret:
		return cli.NewInvalidFlagOptionError(fmt.Sprintf("the secret is given both with --%s and in --%s; give it in only one of them", stdinFlag, auth.PARAMETER_CLIENT_SECRET))
	case inArgument && inClientSecret:
		return cli.NewInvalidFlagOptionError(fmt.Sprintf("the secret is given both as an argument and in --%s; give it in only one of them", auth.PARAMETER_CLIENT_SECRET))
	}

	config.AddDefaultValue(ConfigurationNewAuthenticationToken, func(c configuration.Configuration, existingValue interface{}) (interface{}, error) {
		if argument, ok := existingValue.(string); ok && argument != "" {
			return argument, nil
		}
		if c.GetBool(stdinFlag) {
			return authstdin.ReadSecret(stdin)
		}
		return "", nil
	})
	config.AddAlternativeKeys(auth.PARAMETER_CLIENT_SECRET, []string{ConfigurationNewAuthenticationToken})
	// Values cached before the registrations would hide them; a clone inherits its parent's cache.
	config.ClearCache()

	secret, err := config.GetStringWithError(ConfigurationNewAuthenticationToken)
	if err != nil {
		return err
	}
	// An empty value would count as set and switch a lone --client-id to the client credentials grant.
	if secret != "" {
		config.Set(ConfigurationNewAuthenticationToken, secret)
	}
	if fromStdin {
		return checkStdinAuthType(config)
	}
	return nil
}

// checkStdinAuthType fails when the authentication that would run ignores the secret on stdin.
func checkStdinAuthType(config configuration.Configuration) error {
	authType := authTypeOf(config)
	switch {
	case strings.EqualFold(authType, auth.AUTH_TYPE_TOKEN):
		return cli.NewInvalidFlagOptionError(fmt.Sprintf("token authentication doesn't read stdin: give the API token as an argument instead of --%s; --%s takes a PAT, or a client secret or private key with --%s",
			stdinFlag, stdinFlag, auth.PARAMETER_CLIENT_ID))
	case strings.EqualFold(authType, auth.AUTH_TYPE_PAT), config.GetString(auth.PARAMETER_CLIENT_ID) != "":
		return nil
	default:
		return cli.NewInvalidFlagOptionError(fmt.Sprintf("--%s needs --%s=<id> to log in with a client secret or private key: without it, %s authentication opens a browser login, which ignores stdin; to log in with a PAT, pipe it without --%s",
			stdinFlag, auth.PARAMETER_CLIENT_ID, authType, AuthTypeParameter))
	}
}

func authTypeOf(config configuration.Configuration) string {
	if authType := config.GetString(AuthTypeParameter); authType != "" {
		return authType
	}
	return autoDetectAuthType(config)
}

func autoDetectAuthType(config configuration.Configuration) string {
	// currently the auth workflow defaults to traditional token auth when an IDE environment is detected
	// this will need to change if IDEs want to invoke this workflow for oauth/PAT
	integration := config.GetString(configuration.INTEGRATION_NAME)
	if pgk_utils.IsSnykIde(integration) {
		return auth.AUTH_TYPE_TOKEN
	}

	// A client secret can look like an API token or a PAT.
	if config.GetString(auth.PARAMETER_CLIENT_ID) != "" {
		return auth.AUTH_TYPE_OAUTH
	}

	// testing if an API token was specified
	token := config.GetString(ConfigurationNewAuthenticationToken)
	if len(token) > 0 && auth.IsAuthTypeToken(token) {
		return auth.AUTH_TYPE_TOKEN
	}

	// check if auth type is PAT
	if len(token) > 0 && auth.IsAuthTypePAT(token) {
		return auth.AUTH_TYPE_PAT
	}

	return auth.AUTH_TYPE_OAUTH
}

// clearCredentialTimeout bounds the wait for the storage lock held by another process.
const clearCredentialTimeout = 10 * time.Second

// storedMachineCredentials returns the names of the configurations that hold a machine credential, after
// checking that the storage the login deletes it from can be used.
func storedMachineCredentials(configs map[string]configuration.Configuration) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), clearCredentialTimeout)
	defer cancel()
	var names []string
	for name, c := range configs {
		if c.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE) == "" {
			continue
		}
		if err := machinecredential.CheckStorage(ctx, c); err != nil && !errors.Is(err, configuration.ErrNoStorage) {
			return nil, fmt.Errorf("the storage of the %s configuration, which holds the machine credential, cannot be used: %w", name, err)
		}
		names = append(names, name)
	}
	return names, nil
}

// deleteMachineCredentials removes, after a successful login, the machine credential from the configurations in
// names, then the machine token from every configuration.
func deleteMachineCredentials(configs map[string]configuration.Configuration, names []string, loggedIn bool) error {
	if !loggedIn {
		return nil
	}
	for _, name := range names {
		ctx, cancel := context.WithTimeout(context.Background(), clearCredentialTimeout)
		err := machinecredential.Clear(ctx, configs[name])
		cancel()
		if err != nil {
			// the machine stays active, so it keeps its token and the region the token was minted in
			return fmt.Errorf("the login succeeded, but the machine credential is still stored in the %s configuration and will be used: %w", name, err)
		}
	}
	var errs []error
	var failedStorages []configuration.Storage
	for _, name := range slices.Sorted(maps.Keys(configs)) {
		c := configs[name]
		// another process holding the machine credential may have minted a token this process never read
		if !slices.Contains(names, name) && c.GetString(auth.CONFIG_KEY_MACHINE_TOKEN) == "" {
			continue
		}
		storage := c.GetStorage()
		if storage != nil && slices.Contains(failedStorages, storage) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), clearCredentialTimeout)
		err := c.UnsetWithError(ctx, auth.CONFIG_KEY_MACHINE_TOKEN)
		cancel()
		switch {
		case errors.Is(err, configuration.ErrNoStorage):
			c.Unset(auth.CONFIG_KEY_MACHINE_TOKEN)
		case err != nil:
			failedStorages = append(failedStorages, storage)
			errs = append(errs, fmt.Errorf("the login succeeded, but the machine token is still stored in the %s configuration: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// AuthEntryPointDI runs the login. newAuthenticator builds the OAuth authenticator on the configuration the
// login runs on, which receives the new token.
func AuthEntryPointDI(invocationCtx workflow.InvocationContext, logger *zerolog.Logger, engine workflow.Engine, newAuthenticator func(configuration.Configuration) auth.Authenticator) (err error) {
	analytics := invocationCtx.GetAnalytics()
	globalConfig := engine.GetConfiguration()
	config := invocationCtx.GetConfiguration()

	authType := authTypeOf(config)

	logger.Printf("Authentication Type: %s", authType)
	analytics.AddExtensionStringValue(AuthTypeParameter, authType)

	// Before the deferred cleanup is set up: it would delete the credential this login saves.
	if secret := config.GetString(auth.PARAMETER_CLIENT_SECRET); isPEM(secret) {
		source := secretSource(config)
		// The other flows would ignore the key or forward it to the legacy CLI in its arguments.
		if !strings.EqualFold(authType, auth.AUTH_TYPE_OAUTH) {
			return fmt.Errorf("a private key in %s needs --%s=%s, but the authentication type is %s",
				source, AuthTypeParameter, auth.AUTH_TYPE_OAUTH, authType)
		}
		return authenticateWithPrivateKey(invocationCtx, logger, config, globalConfig, secret, source)
	}

	if storageErr := configuration.CheckStorage(invocationCtx.Context(), config); storageErr != nil && !errors.Is(storageErr, configuration.ErrNoStorage) {
		return cli.NewConfigNotPersistedError(fmt.Sprintf("The login is refused because the credentials cannot be stored: %s", storageErr), snyk_errors.WithCause(storageErr))
	}

	// The machine keeps its stored credential until the login succeeds.
	credentialConfigs := map[string]configuration.Configuration{"local": config, "global": globalConfig}
	machineCredentials, err := storedMachineCredentials(credentialConfigs)
	if err != nil {
		return err
	}
	loggedIn := false
	defer func() {
		if deleteErr := deleteMachineCredentials(credentialConfigs, machineCredentials, loggedIn); deleteErr != nil {
			err = deleteErr
		}
	}()

	existingSnykToken := config.GetString(configuration.AUTHENTICATION_TOKEN)
	// always attempt to clear existing tokens before triggering auth for current config clone and global config
	clearUserTokens(logger, config, globalConfig)

	if strings.EqualFold(authType, auth.AUTH_TYPE_OAUTH) { // OAUTH flow
		headless := config.GetBool(headlessFlag)
		logger.Printf("Headless: %v", headless)

		// the login page and token endpoint follow the configured region, not the machine token's
		loginConfig := config.Clone()
		useUserCredential(loginConfig)
		err = newAuthenticator(loginConfig).Authenticate()
		if err != nil {
			return err
		}

		newToken := loginConfig.Get(auth.CONFIG_KEY_OAUTH_TOKEN)
		config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, newToken)
		globalConfig.Set(auth.CONFIG_KEY_OAUTH_TOKEN, newToken)
		loggedIn = true

		err = ui.DefaultUi().Output(auth.AUTHENTICATED_MESSAGE)
		if err != nil {
			logger.Debug().Err(err).Msg("Failed to output authenticated message")
		}
	} else if strings.EqualFold(authType, auth.AUTH_TYPE_PAT) { // PAT flow
		globalConfig.PersistInStorage(auth.CONFIG_KEY_TOKEN)
		pat := config.GetString(ConfigurationNewAuthenticationToken)

		logger.Print("Validating pat")
		whoamiConfig := config.Clone()
		whoamiConfig.ClearCache()
		// we don't want to use the cache here, so this is a workaround
		whoamiConfig.Set(configuration.FLAG_EXPERIMENTAL, true)
		whoamiConfig.Set(configuration.AUTHENTICATION_TOKEN, pat)
		useUserCredential(whoamiConfig)
		_, whoamiErr := engine.InvokeWithConfig(workflow.NewWorkflowIdentifier("whoami"), whoamiConfig)
		if whoamiErr != nil {
			// reset config file
			if len(existingSnykToken) > 0 {
				config.Set(auth.CONFIG_KEY_TOKEN, existingSnykToken)
			}
			return whoamiErr
		}

		logger.Print("Validation successful; set pat credentials in config")
		// we don't want to use the cache here, so this is a workaround
		globalConfig.ClearCache()
		globalConfig.Set(auth.CONFIG_KEY_TOKEN, pat)
		loggedIn = true

		err = ui.DefaultUi().Output(auth.AUTHENTICATED_MESSAGE)
		if err != nil {
			logger.Debug().Err(err).Msg("Failed to output authenticated message")
		}
	} else { // LEGACY flow
		legacyConfig := config.Clone()
		legacyConfig.Set(configuration.RAW_CMD_ARGS, os.Args[1:])
		legacyConfig.Set(configuration.WORKFLOW_USE_STDIO, true)
		legacyConfig.Set(configuration.AUTHENTICATION_TOKEN, "") // clear token to avoid using it during authentication
		useUserCredential(legacyConfig)

		_, legacyCLIError := engine.InvokeWithConfig(workflow.NewWorkflowIdentifier("legacycli"), legacyConfig)
		if legacyCLIError != nil {
			return legacyCLIError
		}
		loggedIn = true
	}

	return err
}

// useUserCredential makes config and its later clones authenticate with the user token, whatever else is stored.
func useUserCredential(config configuration.Configuration) {
	config.AddDefaultValue(auth.CONFIG_KEY_ACTIVE_CREDENTIAL, func(configuration.Configuration, any) (any, error) {
		return string(auth.CredentialKindUser), nil
	})
	config.ClearCache()
}

func clearUserTokens(logger *zerolog.Logger, config, globalConfig configuration.Configuration) {
	logger.Print("Unset existing auth keys")
	config.Unset(configuration.AUTHENTICATION_TOKEN)
	config.Unset(auth.CONFIG_KEY_OAUTH_TOKEN)
	globalConfig.Unset(configuration.AUTHENTICATION_TOKEN)
	globalConfig.Unset(auth.CONFIG_KEY_OAUTH_TOKEN)
}

func isPEM(secret string) bool {
	return strings.HasPrefix(strings.TrimSpace(secret), "-----BEGIN")
}

// secretSource names, for error messages, where the user gave the secret that --client-secret
// returns.
func secretSource(config configuration.Configuration) string {
	if config.GetBool(stdinFlag) {
		return "the --" + stdinFlag + " input"
	}
	if config.GetString(ConfigurationNewAuthenticationToken) != "" {
		return "the argument"
	}
	return "--" + auth.PARAMETER_CLIENT_SECRET
}

// authenticateWithPrivateKey logs in with the client credentials grant and a private_key_jwt client
// assertion signed by keyPEM, then stores the key so that later processes can mint their own tokens.
func authenticateWithPrivateKey(invocationCtx workflow.InvocationContext, logger *zerolog.Logger, config, globalConfig configuration.Configuration, keyPEM, source string) error {
	clientID := config.GetString(auth.PARAMETER_CLIENT_ID)
	if clientID == "" {
		return fmt.Errorf("a private key in %s needs --%s", source, auth.PARAMETER_CLIENT_ID)
	}
	key, err := machineenrollment.ParseKeyPEM([]byte(keyPEM))
	if err != nil {
		return fmt.Errorf("%s looks like a PEM private key but cannot be used: %w. "+
			"It must be an unencrypted PKCS#8 RSA or P-256 key (BEGIN PRIVATE KEY) with real line breaks; "+
			"convert other formats with `openssl pkcs8 -topk8 -nocrypt -in <key file>`", source, err)
	}
	credential := machinecredential.Credential{ClientID: clientID, Key: key}
	if err = checkPrivateKeyStorage(invocationCtx.Context(), config); err != nil {
		return err
	}
	token, err := mintToken(invocationCtx.GetNetworkAccess().GetUnauthorizedHttpClient(), apiURLWithoutStoredTokens(config), credential)
	if err != nil {
		return err
	}
	saveCtx, cancel := context.WithTimeout(invocationCtx.Context(), storeTimeout)
	defer cancel()
	if err = machinecredential.Save(saveCtx, config, credential); err != nil {
		return err
	}
	if globalConfig != config {
		if err = machinecredential.Publish(globalConfig, credential); err != nil {
			return err
		}
	}
	clearUserTokens(logger, config, globalConfig)
	// Later processes derive the API URL from this token's audience.
	config.PersistInStorage(auth.CONFIG_KEY_MACHINE_TOKEN)
	config.Set(auth.CONFIG_KEY_MACHINE_TOKEN, token)
	globalConfig.Set(auth.CONFIG_KEY_MACHINE_TOKEN, token)
	if err = invocationCtx.GetUserInterface().Output(auth.AUTHENTICATED_MESSAGE); err != nil {
		logger.Debug().Err(err).Msg("Failed to output authenticated message")
	}
	return nil
}

// apiURLWithoutStoredTokens hides the stored user and machine tokens, whose region would win over the
// configured API URL, and the system scope, whose bound origin would replace it, on a clone: a clone does not
// inherit the persisted keys, so its Sets never reach the storage.
func apiURLWithoutStoredTokens(config configuration.Configuration) string {
	urlConfig := config.Clone()
	urlConfig.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, false)
	urlConfig.Set(configuration.AUTHENTICATION_TOKEN, "")
	urlConfig.Set(auth.CONFIG_KEY_OAUTH_TOKEN, "")
	urlConfig.Set(auth.CONFIG_KEY_MACHINE_TOKEN, "")
	return urlConfig.GetString(configuration.API_URL)
}

func checkPrivateKeyStorage(ctx context.Context, config configuration.Configuration) error {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	if err := machinecredential.CheckStorage(ctx, config); err != nil {
		return fmt.Errorf("the private key cannot be stored: %w", err)
	}
	return nil
}

// mintToken works on a throwaway configuration, because the authenticator persists the token it
// mints, and nothing may be stored before the key is.
func mintToken(httpClient *http.Client, apiURL string, credential machinecredential.Credential) (string, error) {
	mintConfig := configuration.NewWithOpts()
	mintConfig.Set(configuration.API_URL, apiURL)
	identity := credential.Identity()
	authenticator := auth.NewOAuth2AuthenticatorWithOpts(mintConfig,
		auth.WithHttpClient(httpClient),
		auth.WithClientIdentity(identity))
	if err := authenticator.Authenticate(); err != nil {
		return "", fmt.Errorf("failed authenticating as client %s, so nothing was stored: %w", identity.ClientID, err)
	}
	return mintConfig.GetString(auth.CONFIG_KEY_MACHINE_TOKEN), nil
}
