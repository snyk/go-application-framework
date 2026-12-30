package app

import (
	"context"
	"crypto/fips140"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	zlog "github.com/rs/zerolog/log"

	"github.com/snyk/go-httpauth/pkg/httpauth"

	"github.com/snyk/go-application-framework/internal/activecredential"
	"github.com/snyk/go-application-framework/internal/api"
	"github.com/snyk/go-application-framework/internal/configprofile"
	"github.com/snyk/go-application-framework/internal/constants"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineid"
	"github.com/snyk/go-application-framework/internal/presenters"
	"github.com/snyk/go-application-framework/internal/systemscope"
	"github.com/snyk/go-application-framework/internal/utils"
	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
	localworkflows "github.com/snyk/go-application-framework/pkg/local_workflows"
	"github.com/snyk/go-application-framework/pkg/local_workflows/config_utils"
	"github.com/snyk/go-application-framework/pkg/networking/middleware"
	pkg_utils "github.com/snyk/go-application-framework/pkg/utils"
	"github.com/snyk/go-application-framework/pkg/utils/conversion"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

// OrgLookup records how the ORGANIZATION value was resolved.
type OrgLookup string

const (
	// orgLookupSourceKey is the instrumentation extension key for the OrgLookup value.
	orgLookupSourceKey = "gaf.app.defaultfunc.organization.lookup"

	// Values for orgLookupSourceKey.
	orgLookupProvidedID         OrgLookup = "provided_id"
	orgLookupProvidedSlug       OrgLookup = "provided_slug"
	orgLookupProvidedSlugFailed OrgLookup = "provided_slug_failed"
	orgLookupDefault            OrgLookup = "default"
	orgLookupDefaultFailed      OrgLookup = "default_failed"

	// defaultProfileDirName is the name of the profile directory in the default storage directory.
	defaultProfileDirName = configprofile.DirName
)

type instrumentationRecorder struct {
	collector analytics.InstrumentationCollector
	logger    *zerolog.Logger
}

// newInstrumentationRecorder wraps the analytics.InstrumentationCollector to prevent nil-check panics
// (e.g. during engine Init, before e.analytics is assigned).
func newInstrumentationRecorder(engine workflow.Engine, logger *zerolog.Logger) instrumentationRecorder {
	r := instrumentationRecorder{
		logger: logger,
	}
	if a := engine.GetAnalytics(); a != nil {
		r.collector = a.GetInstrumentation()
	}
	return r
}

//nolint:unparam // the method is general-purpose and can receive any key, value
func (r instrumentationRecorder) addExtension(key string, value any) {
	if r.collector == nil {
		r.logger.Debug().Msgf("Instrumentation collector is nil, skipping extension for key: %s, value: %v", key, value)
		return
	}
	r.collector.AddExtension(key, value)
}

func defaultFuncOrganizationSlug(engine workflow.Engine, config configuration.Configuration, logger *zerolog.Logger, apiClientFactory func(url string, client *http.Client) api.ApiClient) configuration.DefaultValueFunction {
	err := config.AddKeyDependency(configuration.ORGANIZATION_SLUG, configuration.ORGANIZATION)
	if err != nil {
		logger.Print("Failed to add dependency for ORGANIZATION_SLUG:", err)
	}

	callback := func(c configuration.Configuration, existingValue any) (any, error) {
		url := c.GetString(configuration.API_URL)
		client := workflow.CreateNetworkAccessFromEngine(engine, c).GetHttpClient()
		apiClient := apiClientFactory(url, client)
		orgId := c.GetString(configuration.ORGANIZATION)
		if len(orgId) == 0 {
			return existingValue, nil
		}
		slugName, err := apiClient.GetSlugFromOrgId(context.Background(), orgId)
		if err != nil {
			logger.Print("Failed to determine slugname for \"ORGANIZATION_SLUG\":", err)
		}
		return slugName, nil
	}
	return callback
}

func defaultFuncOrganization(engine workflow.Engine, config configuration.Configuration, logger *zerolog.Logger, apiClientFactory func(url string, client *http.Client) api.ApiClient) configuration.DefaultValueFunction {
	err := config.AddKeyDependency(configuration.ORGANIZATION, configuration.API_URL)
	if err != nil {
		logger.Print("Failed to add dependency for ORGANIZATION:", err)
	}
	// the organization is looked up with these credentials, so a clone changing them must not reuse a cached value
	for _, credentialKey := range []string{configuration.AUTHENTICATION_TOKEN, configuration.AUTHENTICATION_BEARER_TOKEN, auth.CONFIG_KEY_OAUTH_TOKEN, auth.CONFIG_KEY_MACHINE_TOKEN} {
		err = config.AddKeyDependency(configuration.ORGANIZATION, credentialKey)
		if err != nil {
			logger.Print("Failed to add dependency for ORGANIZATION:", err)
		}
	}

	callback := func(c configuration.Configuration, existingValue interface{}) (interface{}, error) {
		// network access and API url follow the configuration the value is resolved on, so that a clone's
		// own credentials and host are used.
		client := workflow.CreateNetworkAccessFromEngine(engine, c).GetHttpClient()
		instrumentation := newInstrumentationRecorder(engine, logger)
		instrumentation.addExtension(orgLookupSourceKey, orgLookupDefault)
		url := c.GetString(configuration.API_URL)
		apiClient := apiClientFactory(url, client)
		existingString, ok := existingValue.(string)
		if existingValue != nil && ok && len(existingString) > 0 {
			orgId := existingString
			_, err := uuid.Parse(orgId)
			isSlugName := err != nil
			if isSlugName {
				orgId, err = apiClient.GetOrgIdFromSlug(context.Background(), existingString)
				if err != nil {
					instrumentation.addExtension(orgLookupSourceKey, orgLookupProvidedSlugFailed)
					logger.Print("Failed to lookup \"ORGANIZATION\" id from slugname :", err)
				} else {
					instrumentation.addExtension(orgLookupSourceKey, orgLookupProvidedSlug)
					return orgId, nil
				}
			} else {
				// TODO [CLI-436] - we always return the org ID here, even if it is not valid, which is not what we do for slugs
				// it makes this datapoint a bit ambiguous as a result
				instrumentation.addExtension(orgLookupSourceKey, orgLookupProvidedID)
				return orgId, nil
			}
		}

		orgId, err := apiClient.GetDefaultOrgId(context.Background())
		if err != nil {
			instrumentation.addExtension(orgLookupSourceKey, orgLookupDefaultFailed)
			logger.Print("Failed to determine default value for \"ORGANIZATION\":", err)
		}
		return orgId, err
	}
	return callback
}

func defaultFuncTenantId(engine workflow.Engine, config configuration.Configuration, logger *zerolog.Logger, apiClientFactory func(url string, client *http.Client) api.ApiClient) configuration.DefaultValueFunction {
	// the tenant is looked up with these credentials and for this org, so a clone changing them must not reuse a cached value
	for _, key := range []string{configuration.API_URL, configuration.AUTHENTICATION_TOKEN, configuration.AUTHENTICATION_BEARER_TOKEN, auth.CONFIG_KEY_OAUTH_TOKEN, auth.CONFIG_KEY_MACHINE_TOKEN, auth.CONFIG_KEY_ACTIVE_CREDENTIAL, configuration.ORGANIZATION} {
		if err := config.AddKeyDependency(configuration.TENANT, key); err != nil {
			logger.Print("Failed to add dependency for TENANT:", err)
		}
	}

	callback := func(c configuration.Configuration, existingValue any) (any, error) {
		if existing, ok := existingValue.(string); ok && len(existing) > 0 {
			return existing, nil
		}

		tenantId, err := lookupTenantId(engine, c, apiClientFactory)
		if err != nil {
			logger.Print("Failed to determine default value for \"TENANT\":", err)
		}
		return tenantId, err
	}
	return callback
}

func lookupTenantId(engine workflow.Engine, c configuration.Configuration, apiClientFactory func(url string, client *http.Client) api.ApiClient) (string, error) {
	client := workflow.CreateNetworkAccessFromEngine(engine, c).GetHttpClient()
	apiClient := apiClientFactory(c.GetString(configuration.API_URL), client)

	// only a machine can read its own record
	if auth.CredentialKind(c.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL)) == auth.CredentialKindMachine {
		return apiClient.GetMachineTenantId(context.Background())
	}

	orgId, err := c.GetStringWithError(configuration.ORGANIZATION)
	if err != nil {
		return "", err
	}
	if orgId == "" {
		return "", errors.New("no organization to look up the tenant of")
	}
	return apiClient.GetTenantIdFromOrgId(context.Background(), orgId)
}

// boundOrigin returns the origin of the machine credential while it is the active credential, and "" otherwise.
func boundOrigin(config configuration.Configuration) string {
	if auth.CurrentCredential(config) != auth.CredentialKindMachine {
		return ""
	}
	return machinecredential.BoundOrigin(config)
}

// defaultFuncAdditionalAuthUrls drops the additional URLs while the machine credential is bound, so its tokens go only
// to its origin.
func defaultFuncAdditionalAuthUrls(config configuration.Configuration, logger *zerolog.Logger) configuration.DefaultValueFunction {
	for _, key := range []string{auth.CONFIG_KEY_ACTIVE_CREDENTIAL, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE} {
		if err := config.AddKeyDependency(configuration.AUTHENTICATION_ADDITIONAL_URLS, key); err != nil {
			logger.Print("Failed to add dependency for AUTHENTICATION_ADDITIONAL_URLS:", err)
		}
	}
	return func(c configuration.Configuration, existingValue any) (any, error) {
		if boundOrigin(c) != "" {
			return nil, nil
		}
		return existingValue, nil
	}
}

func defaultFuncApiUrl(globalConfig configuration.Configuration, logger *zerolog.Logger) configuration.DefaultValueFunction {
	err := globalConfig.AddKeyDependency(configuration.API_URL, configuration.AUTHENTICATION_TOKEN)
	if err != nil {
		logger.Print("Failed to add dependency for API_URL:", err)
	}
	for _, key := range []string{auth.CONFIG_KEY_OAUTH_TOKEN, auth.CONFIG_KEY_MACHINE_TOKEN, auth.CONFIG_KEY_ACTIVE_CREDENTIAL, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE} {
		if err = globalConfig.AddKeyDependency(configuration.API_URL, key); err != nil {
			logger.Print("Failed to add dependency for API_URL:", err)
		}
	}

	callback := func(config configuration.Configuration, existingValue interface{}) (interface{}, error) {
		if origin := boundOrigin(config); origin != "" {
			return origin, nil
		}

		urlString := constants.SNYK_DEFAULT_API_URL
		authToken := config.GetString(configuration.AUTHENTICATION_TOKEN)

		// If a user specified their own value, start by respecting that
		if existingValue != nil {
			if temp, ok := existingValue.(string); ok {
				urlString = temp
			}
		}

		// If the active credential has an oauth token with a URL in the audience claim, use that instead
		urlFromOauthToken, err := auth.GetAudienceClaimFromOauthToken(config.GetString(activecredential.OAuthTokenKey(config)))
		if err != nil {
			logger.Warn().Err(err).Msg("failed to read oauth token")
		}

		if len(urlFromOauthToken) > 0 && len(urlFromOauthToken[0]) > 0 {
			urlString = urlFromOauthToken[0]
		}

		// Same logic for PAT - if a PAT is provided, and it has a URL in the claims, use that instead
		if auth.IsAuthTypePAT(authToken) {
			apiUrl, claimsErr := auth.GetApiUrlFromPAT(authToken)
			if claimsErr != nil {
				logger.Warn().Err(claimsErr).Msg("failed to get api url from pat")
			}
			if len(apiUrl) > 0 {
				urlString = apiUrl
			}
		}

		apiString, err := api.GetCanonicalApiUrlFromString(urlString)
		if err != nil {
			logger.Warn().Err(err).Str(configuration.API_URL, urlString).Msg("failed to get api url")
		}
		return apiString, nil
	}
	return callback
}

func defaultInputDirectory() configuration.DefaultValueFunction {
	callback := func(_ configuration.Configuration, existingValue interface{}) (interface{}, error) {
		// Check if we have a valid string value
		existingString, isString := existingValue.(string)
		if isString && len(existingString) > 0 {
			// Return the string value as-is (preserving any whitespace)
			return existingString, nil
		}

		existingStringSlice, isStringSlice := existingValue.([]string)
		resultingSlice := []string{}
		for _, s := range existingStringSlice {
			if len(s) > 0 {
				resultingSlice = append(resultingSlice, s)
			}
		}

		if isStringSlice && len(resultingSlice) > 0 {
			// Return the string value as-is (preserving any whitespace)
			return resultingSlice, nil
		}

		// Fall back to current working directory for non-string types or empty strings
		path, err := os.Getwd()
		if err != nil {
			return ".", err
		}
		return path, nil
	}
	return callback
}

func defaultTempDirectory(engine workflow.Engine, logger *zerolog.Logger) configuration.DefaultValueFunction {
	callback := func(c configuration.Configuration, existingValue interface{}) (interface{}, error) {
		version := "0.0.0"
		ri := engine.GetRuntimeInfo()
		if ri != nil && len(ri.GetVersion()) > 0 {
			version = ri.GetVersion()
		}

		if existingValue != nil {
			existingString, ok := existingValue.(string)
			if ok {
				err := pkg_utils.CreateAllDirectories(existingString, version)
				if err != nil {
					logger.Err(err)
				}
			}

			return existingValue, nil
		}

		tmpDir := pkg_utils.GetTemporaryDirectory(c.GetString(configuration.CACHE_PATH), version)
		err := pkg_utils.CreateAllDirectories(tmpDir, version)
		if err != nil {
			logger.Err(err)
		}

		return tmpDir, nil
	}
	return callback
}

func defaultPreviewFeaturesEnabled(engine workflow.Engine) configuration.DefaultValueFunction {
	callback := func(_ configuration.Configuration, existingValue interface{}) (interface{}, error) {
		if existingValue != nil {
			return existingValue, nil
		}

		ri := engine.GetRuntimeInfo()
		if ri == nil {
			return false, nil
		}

		version := ri.GetVersion()

		if strings.Contains(version, "-preview") || strings.Contains(version, "-dev") {
			return true, nil
		}

		return false, nil
	}
	return callback
}

// defaultMaxNetworkRequestAttempts returns the default value for the maximum number of network request attempts.
func defaultMaxNetworkRequestAttempts() configuration.DefaultValueFunction {
	callback := func(conf configuration.Configuration, existingValue interface{}) (interface{}, error) {
		const multipleAttempts = 3 // three here is chosen based on other places in the application
		const singleAttempt = 1

		if value, err := conversion.ToInt(existingValue); err == nil && value > 0 && value <= math.MaxInt32 {
			return value, nil
		}

		if utils.NetworkRetriesEnabled(conf) {
			return multipleAttempts, nil
		}
		return singleAttempt, nil
	}
	return callback
}

// GetStringSlice's type switch otherwise wraps a raw env-var CSV string as a
// single unsplit entry, so it must be normalized into a []string first. The
// framework ships oauth2/token for auth-token-refresh retries; applications can
// declare additional service-specific paths via config or environment variable.
func defaultNetworkRequestRetryAllowedPaths() configuration.DefaultValueFunction {
	callback := func(_ configuration.Configuration, existingValue interface{}) (interface{}, error) {
		paths := []string{"oauth2/token"}

		if raw, ok := existingValue.(string); ok {
			for _, part := range strings.Split(raw, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					paths = append(paths, trimmed)
				}
			}
		} else if strSlice, ok := existingValue.([]string); ok {
			paths = append(paths, strSlice...)
		} else if ifaceSlice, ok := existingValue.([]interface{}); ok {
			// Handle JSON-loaded arrays which come as []interface{}
			for _, v := range ifaceSlice {
				if str, ok := v.(string); ok && str != "" {
					paths = append(paths, str)
				}
			}
		}

		return paths, nil
	}
	return callback
}

func defaultMachineID(engine workflow.Engine, logger *zerolog.Logger, extraOpts []machineid.ResolveOption) configuration.DefaultValueFunction {
	opts := []machineid.ResolveOption{machineid.WithLogger(logger), machineid.WithRuntimeInfo(engine.GetRuntimeInfo)}
	return machineid.Resolve(append(opts, extraOpts...)...)
}

// defaultProfileDir is the default of profile.DirKey: for a profile, the directory of its own pinned file; otherwise the
// profile directory next to the pinned config file, else in the default storage directory. When the pinned file was
// rejected, or there is no default storage directory, it returns the error instead of a path.
func defaultProfileDir(config configuration.Configuration, existingValue interface{}) (interface{}, error) {
	if existingValue != nil {
		return existingValue, nil
	}
	if pinned := configuration.PinnedFile(config); pinned != "" {
		if profile.IsProfile(config) {
			return filepath.Dir(pinned), nil
		}
		return filepath.Join(filepath.Dir(pinned), defaultProfileDirName), nil
	}
	if configuration.IsPinned(config) {
		return "", errors.New("the pinned configuration file was rejected")
	}
	storageDir, err := configuration.DefaultStorageDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(storageDir, defaultProfileDirName), nil
}

// initConfiguration initializes the configuration with initial values.
func initConfiguration(engine workflow.Engine, config configuration.Configuration, logger *zerolog.Logger, apiClientFactory func(url string, client *http.Client) api.ApiClient, machineIDOpts ...machineid.ResolveOption) {
	if logger == nil {
		logger = &zlog.Logger
	}
	if apiClientFactory == nil {
		apiClientFactory = func(url string, client *http.Client) api.ApiClient {
			return api.NewApi(url, client)
		}
	}

	dir, err := utils.SnykCacheDir()
	if err != nil {
		logger.Print("Failed to determine cache directory:", err)
	}

	config.AddDefaultValue(configuration.ANALYTICS_DISABLED, configuration.StandardDefaultValueFunction(false))
	config.AddDefaultValue(configuration.WORKFLOW_USE_STDIO, configuration.StandardDefaultValueFunction(false))
	config.AddDefaultValue(configuration.PROXY_AUTHENTICATION_MECHANISM, configuration.StandardDefaultValueFunction(httpauth.StringFromAuthenticationMechanism(httpauth.AnyAuth)))
	config.AddDefaultValue(configuration.CACHE_PATH, configuration.StandardDefaultValueFunction(dir))
	config.AddDefaultValue(profile.DirKey, defaultProfileDir)
	config.AddDefaultValue(configuration.AUTHENTICATION_SUBDOMAINS, configuration.StandardDefaultValueFunction([]string{"deeproxy"}))
	config.AddDefaultValue(configuration.MAX_THREADS, configuration.StandardDefaultValueFunction(runtime.NumCPU()))
	config.AddDefaultValue(presenters.CONFIG_JSON_STRIP_WHITESPACES, configuration.StandardDefaultValueFunction(true))
	config.AddDefaultValue(configuration.MACHINE_ID, defaultMachineID(engine, logger, machineIDOpts))
	// CONFIG_KEY_ALLOWED_HOST_REGEXP's default is kept registered only so
	// any external caller still using IsValidAuthHost directly keeps
	// working; GAF's own validation no longer reads this key (see
	// IsValidSnykHost). Remove once that's confirmed unused downstream.
	config.AddDefaultValue(auth.CONFIG_KEY_ALLOWED_HOST_REGEXP, configuration.StandardDefaultValueFunction(constants.SNYK_DEFAULT_ALLOWED_HOST_REGEXP))
	config.AddDefaultValue(auth.CONFIG_KEY_ALLOWED_HOSTS, configuration.StandardDefaultValueFunction(constants.SNYK_DEFAULT_ALLOWED_HOST_DOMAINS))

	// set default filesize threshold to 512MB
	config.AddDefaultValue(configuration.IN_MEMORY_THRESHOLD_BYTES, configuration.StandardDefaultValueFunction(constants.SNYK_DEFAULT_IN_MEMORY_THRESHOLD_MB))
	err = config.AddKeyDependency(configuration.TEMP_DIR_PATH, configuration.CACHE_PATH)
	if err != nil {
		logger.Print("Failed to add dependency for TEMP_DIR_PATH:", err)
	}
	config.AddDefaultValue(configuration.TEMP_DIR_PATH, defaultTempDirectory(engine, logger))

	config.AddDefaultValue(configuration.API_URL, defaultFuncApiUrl(config, logger))
	config.AddDefaultValue(configuration.AUTHENTICATION_ADDITIONAL_URLS, defaultFuncAdditionalAuthUrls(config, logger))

	err = config.AddKeyDependency(configuration.WEB_APP_URL, configuration.API_URL)
	if err != nil {
		logger.Print("Failed to add dependency for WEB_APP_URL:", err)
	}

	config.AddDefaultValue(configuration.WEB_APP_URL, func(c configuration.Configuration, existingValue any) (any, error) {
		canonicalApiUrl := c.GetString(configuration.API_URL)
		appUrl, appUrlErr := api.DeriveAppUrl(canonicalApiUrl)
		if appUrlErr != nil {
			logger.Print("Failed to determine default value for \"WEB_APP_URL\":", appUrlErr)
		}

		return appUrl, nil
	})

	config.AddDefaultValue(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, configuration.StandardDefaultValueFunction(false))
	machinecredential.RegisterSystemCredential(config, logger)
	config.SetStorage(systemscope.NewRouter(config.GetStorage(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, machinecredential.IsSystemWrite))
	if err = auth.RegisterActiveCredential(config); err != nil {
		logger.Print("Failed to add dependency for the active credential:", err)
	}
	if err = auth.RegisterMachineFleetKeyID(config); err != nil {
		logger.Print("Failed to add dependency for the machine fleet key id:", err)
	}

	config.AddDefaultValue(configuration.ORGANIZATION, defaultFuncOrganization(engine, config, logger, apiClientFactory))
	config.AddDefaultValue(configuration.ORGANIZATION_SLUG, defaultFuncOrganizationSlug(engine, config, logger, apiClientFactory))
	config.AddDefaultValue(configuration.TENANT, defaultFuncTenantId(engine, config, logger, apiClientFactory))

	config.AddDefaultValue(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, func(_ configuration.Configuration, existingValue any) (any, error) {
		if existingValue == nil {
			return true, nil
		} else {
			return existingValue, nil
		}
	})

	err = config.AddKeyDependency(configuration.IS_FEDRAMP, configuration.API_URL)
	if err != nil {
		logger.Print("Failed to add dependency for IS_FEDRAMP:", err)
	}

	config.AddDefaultValue(configuration.IS_FEDRAMP, func(c configuration.Configuration, existingValue any) (any, error) {
		if existingValue == nil {
			return api.IsFedramp(c.GetString(configuration.API_URL)), nil
		} else {
			return existingValue, nil
		}
	})

	config.AddDefaultValue(configuration.INPUT_DIRECTORY, defaultInputDirectory())
	config.AddDefaultValue(configuration.PREVIEW_FEATURES_ENABLED, defaultPreviewFeaturesEnabled(engine))
	err = config.AddKeyDependency(configuration.CUSTOM_CONFIG_FILES, "configfile")
	if err != nil {
		logger.Print("Failed to add dependency for CUSTOM_CONFIG_FILES:", err)
	}
	config.AddDefaultValue(configuration.CUSTOM_CONFIG_FILES, customConfigFiles())
	config.AddDefaultValue(middleware.ConfigurationKeyRequestAttempts, defaultMaxNetworkRequestAttempts())
	config.AddDefaultValue(configuration.NETWORK_REQUEST_RETRY_ALLOWED_PATHS, defaultNetworkRequestRetryAllowedPaths())
	config.AddDefaultValue(configuration.FIPS_ENABLED, configuration.StandardDefaultValueFunction(fips140.Enabled()))
	config.AddDefaultValue(pkg_utils.FF_FILE_FILTER_GIT_SEMANTICS, configuration.StandardDefaultValueFunction(false))

	config_utils.AddFeatureFlagsToConfig(engine, map[string]string{
		pkg_utils.FF_FILE_FILTER_METACHARACTER_FIX:   "clientFileFilterGitignore_MetaCharFix",
		pkg_utils.FF_GITIGNORE_RESPECT_TRACKED_FILES: "clientFileFilterGitignore_TrackedFilesRollout",
	})
}

func customConfigFiles() configuration.DefaultValueFunction {
	return func(c configuration.Configuration, existingValue interface{}) (interface{}, error) {
		var files []string
		// last file usually wins if the same values are configured
		// Precedence should be:
		//   1. std files in current folder
		//   2. given global config file
		//   3. std files global

		files = append(files, ".snyk.env")
		files = append(files, ".envrc")
		files = append(files, ".snyk.env."+runtime.GOOS)
		files = append(files, ".envrc."+runtime.GOOS)

		configFile := c.GetString("configfile")
		if configFile != "" {
			files = append(files, configFile)
		}

		home, err := os.UserHomeDir()
		if err != nil {
			return files, err
		}

		files = append(files, filepath.Join(home, "/.snyk.env"))
		return files, nil
	}
}

// CreateAppEngine creates a new workflow engine.
func CreateAppEngine() workflow.Engine {
	discardLogger := log.New(io.Discard, "", 0)
	return CreateAppEngineWithOptions(WithConfiguration(configuration.New()), WithLogger(discardLogger))
}

func CreateAppEngineWithOptions(opts ...Opts) workflow.Engine {
	return createAppEngine(nil, opts...)
}

func createAppEngine(machineIDOpts []machineid.ResolveOption, opts ...Opts) workflow.Engine {
	engine := createConfiguredEngine(machineIDOpts, opts...)
	engine.AddExtensionInitializer(localworkflows.Init)
	return engine
}

// CreateConfiguredEngineWithOptions creates a workflow engine with the same configuration defaults as
// CreateAppEngineWithOptions but registers no workflows. The caller adds an extension initializer for each
// workflow it invokes, including any workflow those invoke; invoking an unregistered workflow fails. A binary
// that uses only this constructor does not link the built-in workflows it does not register.
func CreateConfiguredEngineWithOptions(opts ...Opts) workflow.Engine {
	return createConfiguredEngine(nil, opts...)
}

func createConfiguredEngine(machineIDOpts []machineid.ResolveOption, opts ...Opts) workflow.Engine {
	engine := workflow.NewDefaultWorkFlowEngine()

	for _, opt := range opts {
		opt(engine)
	}

	config := engine.GetConfiguration()
	if config != nil {
		initConfiguration(engine, config, engine.GetLogger(), nil, machineIDOpts...)
	}
	return engine
}

// Deprecated: Use CreateAppEngineWithOptions instead.
func CreateAppEngineWithLogger(logger *log.Logger) workflow.Engine {
	return CreateAppEngineWithOptions(WithLogger(logger))
}
