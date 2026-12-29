package localworkflows

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/pflag"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
	"github.com/snyk/go-application-framework/pkg/local_workflows/config_utils"
	"github.com/snyk/go-application-framework/pkg/networking/middleware"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

const (
	machineEnrollWorkflowName = "machine.enroll"
	flagDeviceToken           = machinecredential.CONFIG_KEY_DEVICE_TOKEN
	flagFleetKey              = machinecredential.CONFIG_KEY_FLEET_KEY
	flagFleetKeyFile          = "fleet-key-file"
	flagScope                 = "scope"
	flagGroup                 = "group"
)

// enrollScope is a value of the --scope flag.
type enrollScope string

const (
	scopeUser   enrollScope = "user"
	scopeSystem enrollScope = "system"
)

const storeTimeout = 30 * time.Second

var WORKFLOWID_MACHINE_ENROLL workflow.Identifier = workflow.NewWorkflowIdentifier(machineEnrollWorkflowName)

// InitMachineEnrollWorkflow initializes the machine.enroll workflow before registering it with the engine.
func InitMachineEnrollWorkflow(engine workflow.Engine) error {
	flags := pflag.NewFlagSet(machineEnrollWorkflowName, pflag.ExitOnError)
	flags.String(flagDeviceToken, "", "single-use device token issued for this machine")
	flags.String(flagFleetKey, "", "fleet key registered for this machine, as its PEM file encoded in base64; other users of this system may see a command line argument")
	flags.String(flagFleetKeyFile, "", "path to the PEM file of a fleet key registered for this machine")
	flags.String(flagScope, string(scopeUser), "where to store the machine credential: user or system")
	flags.String(flagGroup, "", "Unix group name or GID allowed to read the system credential file (requires --scope=system)")
	flags.Bool(jsonFlag, false, "output the client id, enrolled machine id and key id in json format")
	if err := flags.MarkHidden(flagScope); err != nil {
		return err
	}
	if err := flags.MarkHidden(flagGroup); err != nil {
		return err
	}

	_, err := engine.Register(WORKFLOWID_MACHINE_ENROLL, workflow.ConfigurationOptionsFromFlagset(config_utils.MarkAsExperimental(flags)), machineEnrollEntryPoint)
	return err
}

// machineEnrollEntryPoint enrolls this machine and stores its credential; the private key never reaches the output.
func machineEnrollEntryPoint(invocationCtx workflow.InvocationContext, _ []workflow.Data) ([]workflow.Data, error) {
	config := invocationCtx.GetConfiguration()
	deviceToken := config.GetString(flagDeviceToken)
	fleetKey := config.GetString(flagFleetKey)
	fleetKeyFile := config.GetString(flagFleetKeyFile)
	if countNonEmpty(deviceToken, fleetKey, fleetKeyFile) != 1 {
		return nil, fmt.Errorf("enrolling needs exactly one of --%s, --%s or --%s", flagDeviceToken, flagFleetKey, flagFleetKeyFile)
	}
	target, err := prepareEnrollTarget(invocationCtx.Context(), config)
	if err != nil {
		return nil, err
	}

	// The host's error handler would replace the service's error response, which carries the
	// enrollment error code, with an error catalog error.
	networkAccess := invocationCtx.GetNetworkAccess().Clone()
	networkAccess.AddErrorHandler(nil)
	httpClient := networkAccess.GetUnauthorizedHttpClient()
	// The device token is single-use and the client key enrolls once: a replay after the server
	// consumed them fails and orphans the client it created.
	ctx := middleware.WithoutRetry(invocationCtx.Context())

	var enrollment machineenrollment.Enrollment
	if deviceToken != "" {
		enrollment, err = machineenrollment.EnrollWithDeviceToken(ctx, httpClient, target.apiURL, deviceToken, time.Now())
	} else {
		readFleetKey := func() (*ecdsa.PrivateKey, error) { return machineenrollment.DecodeFleetKey(fleetKey) }
		if fleetKeyFile != "" {
			readFleetKey = func() (*ecdsa.PrivateKey, error) {
				warnIfReadableByOthers(invocationCtx.GetEnhancedLogger(), fleetKeyFile)
				return machineenrollment.ReadFleetKeyFile(fleetKeyFile)
			}
		}
		enrollment, err = enrollWithFleetKey(ctx, invocationCtx.GetRuntimeInfo(), httpClient, target.apiURL, readFleetKey)
	}
	if err != nil {
		return nil, err
	}

	logReplacement := replacedCredentialLogger(invocationCtx, config, target)
	credential := machinecredential.Credential{ClientID: enrollment.ClientID, Key: enrollment.Key, Origin: target.origin}
	saveFn := machinecredential.Save
	if !target.userScope {
		saveFn = func(ctx context.Context, _ configuration.Configuration, credential machinecredential.Credential) error {
			return machinecredential.SaveSystem(ctx, target.systemStorage, credential)
		}
	}
	if err = storeEnrollmentWith(invocationCtx.Context(), storeTimeout, config, credential, deviceToken != "", saveFn); err != nil {
		return nil, err
	}
	logReplacement()
	engineConfig := invocationCtx.GetEngine().GetConfiguration()
	if target.userScope {
		// Workflows run on a clone, so the engine's own configuration would not see the credential
		// until the next start.
		if engineConfig != config {
			if err = machinecredential.Publish(engineConfig, credential); err != nil {
				return nil, err
			}
		}
		if err = forgetStoredTokens(invocationCtx.Context(), storeTimeout, invocationCtx.GetEnhancedLogger(), config, engineConfig); err != nil {
			return nil, fmt.Errorf("enrolled as client %s, but a stored token could not be removed, so the stored token is still used instead of the machine credential; log out to remove it, or fix the configuration storage and enroll again: %w", credential.ClientID, err)
		}
	} else {
		// Long-lived hosts must see the new system credential without a restart.
		config.ClearCache()
		if engineConfig != nil && engineConfig != config {
			engineConfig.ClearCache()
		}
	}
	return enrollmentData(enrollment, config.GetBool(jsonFlag))
}

type enrollTarget struct {
	userScope     bool
	apiURL        string
	origin        string
	systemStorage *machinecredential.SystemWriteStorage
}

func prepareEnrollTarget(ctx context.Context, config configuration.Configuration) (enrollTarget, error) {
	scope, group, err := parseEnrollScope(config)
	if err != nil {
		return enrollTarget{}, err
	}
	if scope == scopeUser {
		if err = checkCredentialStorage(ctx, storeTimeout, config); err != nil {
			return enrollTarget{}, err
		}
		// The user scope credential wins over a system scope one, so the bound origin must not pick its API URL.
		urlConfig := config.Clone()
		urlConfig.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, false)
		apiURL := urlConfig.GetString(configuration.API_URL)
		origin, originErr := machinecredential.CanonicalOrigin(apiURL)
		if originErr != nil {
			return enrollTarget{}, fmt.Errorf("enrolling failed: %w", originErr)
		}
		return enrollTarget{userScope: true, apiURL: apiURL, origin: origin}, nil
	}

	// Ignore stored user/machine tokens and any prior system credential origin so only explicit
	// API configuration (or the default endpoint) selects the enrollment target.
	origin, err := machinecredential.CanonicalOrigin(apiURLWithoutStoredTokens(config))
	if err != nil {
		return enrollTarget{}, fmt.Errorf("enrolling in system scope failed: %w", err)
	}
	baseDir, err := machinecredential.SystemEnrollBaseDir()
	if err != nil {
		return enrollTarget{}, fmt.Errorf("enrolling is refused because the system credential directory cannot be determined: %w", err)
	}
	profileName, err := resolveEnrollProfileName(config)
	if err != nil {
		return enrollTarget{}, err
	}
	prepCtx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	storage, err := machinecredential.OpenSystemWriteStorage(prepCtx, baseDir, profileName, group, machinecredential.SystemEnrollTrust...)
	if err != nil {
		return enrollTarget{}, fmt.Errorf("enrolling is refused because the credential cannot be stored: %w", err)
	}
	return enrollTarget{apiURL: origin, origin: origin, systemStorage: storage}, nil
}

func parseEnrollScope(config configuration.Configuration) (scope enrollScope, group string, err error) {
	groupSet := config.IsSet(flagGroup)
	scope = scopeUser
	if config.IsSet(flagScope) {
		raw, rawErr := config.GetStringWithError(flagScope)
		if rawErr != nil {
			return "", "", fmt.Errorf("--%s must be a string: %w", flagScope, rawErr)
		}
		scope = enrollScope(raw)
	}
	if !machinecredential.SystemScopeEnabled(config) {
		if scope != scopeUser || groupSet {
			return "", "", errors.New("system-scope enrollment is not enabled")
		}
		return scopeUser, "", nil
	}
	if scope != scopeUser && scope != scopeSystem {
		return "", "", fmt.Errorf("--%s must be %q or %q, got %q", flagScope, scopeUser, scopeSystem, scope)
	}
	if groupSet {
		group, err = config.GetStringWithError(flagGroup)
		if err != nil {
			return "", "", fmt.Errorf("--%s must be a string: %w", flagGroup, err)
		}
		if scope != scopeSystem {
			return "", "", fmt.Errorf("--%s requires --%s=%s", flagGroup, flagScope, scopeSystem)
		}
		if group == "" {
			return "", "", fmt.Errorf("--%s must not be empty", flagGroup)
		}
	}
	return scope, group, nil
}

func resolveEnrollProfileName(config configuration.Configuration) (string, error) {
	if profileName := profile.Name(config); profileName != "" {
		return profileName, nil
	}
	raw, err := config.GetWithError(profile.ConfigKey)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", profile.ConfigKey, err)
	}
	if raw == nil {
		return "", nil
	}
	profileName, err := config.GetStringWithError(profile.ConfigKey)
	if err != nil {
		return "", fmt.Errorf("invalid %s: %w", profile.ConfigKey, err)
	}
	return profileName, nil
}

func countNonEmpty(values ...string) int {
	count := 0
	for _, value := range values {
		if value != "" {
			count++
		}
	}
	return count
}

func enrollmentData(enrollment machineenrollment.Enrollment, asJSON bool) ([]workflow.Data, error) {
	contentType := "text/plain"
	payload := fmt.Appendf(nil, "Enrolled machine %s as client %s with key %s", enrollment.MachineID, enrollment.ClientID, enrollment.KeyID)
	if asJSON {
		var err error
		contentType = "application/json"
		payload, err = json.Marshal(struct {
			ClientID  string `json:"client_id"`
			MachineID string `json:"enrolled_machine_id"`
			KeyID     string `json:"key_id"`
		}{ClientID: enrollment.ClientID, MachineID: enrollment.MachineID, KeyID: enrollment.KeyID})
		if err != nil {
			return nil, err
		}
	}
	return []workflow.Data{workflow.NewData(workflow.NewTypeIdentifier(WORKFLOWID_MACHINE_ENROLL, machineEnrollWorkflowName), contentType, payload)}, nil
}

// checkCredentialStorage proves the credential can be stored before the single-use device token is spent on enrolling.
func checkCredentialStorage(ctx context.Context, timeout time.Duration, config configuration.Configuration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := machinecredential.CheckStorage(ctx, config); err != nil {
		return fmt.Errorf("enrolling is refused because the credential cannot be stored: %w", err)
	}
	return nil
}

func storeEnrollmentWith(ctx context.Context, timeout time.Duration, config configuration.Configuration, credential machinecredential.Credential, usedDeviceToken bool, save func(context.Context, configuration.Configuration, machinecredential.Credential) error) error {
	// The client exists already: an interrupted invocation must not orphan it, and another process's
	// lock must not hold this one forever. WithoutCancel only helps if the host does not exit on SIGINT.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	if err := save(ctx, config, credential); err != nil {
		return storeFailure(credential.ClientID, usedDeviceToken, err)
	}
	return nil
}

// legacyTokenKey is the stored form of configuration.AUTHENTICATION_TOKEN. Only the CLI registers it as an
// alternative key, so it is removed on its own.
const legacyTokenKey = "api"

// forgetStoredTokens removes every login stored by `snyk auth`, and the previous client's machine token, from
// the storage and from both in-memory views, so the enrolled machine authenticates as the new client from now
// on. Authenticators constructed before this keep their token object until they refresh it.
func forgetStoredTokens(ctx context.Context, timeout time.Duration, logger *zerolog.Logger, config, engineConfig configuration.Configuration) error {
	ctx = context.WithoutCancel(ctx)
	// the machine token leaves both configurations first: a later failure must not leave the previous client's token in use
	configs := []configuration.Configuration{config}
	if engineConfig != config {
		configs = append(configs, engineConfig)
	}
	var errs []error
	var failedStorages []configuration.Storage
	for _, key := range []string{auth.CONFIG_KEY_MACHINE_TOKEN, auth.CONFIG_KEY_OAUTH_TOKEN, configuration.AUTHENTICATION_TOKEN, legacyTokenKey} {
		for _, c := range configs {
			storage := c.GetStorage()
			// config is usually a clone sharing the engine's storage: a failure is reported once
			if storage != nil && slices.Contains(failedStorages, storage) {
				continue
			}
			// a timeout per call: a storage that timed out must not leave the other one an expired context
			callCtx, cancel := context.WithTimeout(ctx, timeout)
			err := c.UnsetWithError(callCtx, key)
			cancel()
			switch {
			case errors.Is(err, configuration.ErrNoStorage):
				c.Unset(key)
			case err != nil:
				failedStorages = append(failedStorages, storage)
				errs = append(errs, fmt.Errorf("removing %s: %w", key, err))
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	logger.Debug().Msg("removed the tokens stored before enrolling, if there were any")
	return nil
}

func storeFailure(clientID string, usedDeviceToken bool, cause error) error {
	if usedDeviceToken {
		return fmt.Errorf("enrolled as client %s but the credential could not be stored; the single-use device token is spent, so ask an admin to revoke the client before enrolling again: %w", clientID, cause)
	}
	return fmt.Errorf("enrolled as client %s but the credential could not be stored; the enrollment service created a client for this machine, which an admin may want to revoke: %w", clientID, cause)
}

// replacedCredentialLogger reads the credential that storing overwrites now and returns the function that logs its
// replacement. It never blocks enrolling: a stored credential that can't be read is replaced too. A credential of the
// other scope is not replaced, so it is never named. The system scope credential is the one that preflight read from
// the target file, as the active credential may be a user scope one.
func replacedCredentialLogger(invocationCtx workflow.InvocationContext, config configuration.Configuration, target enrollTarget) func() {
	logger := invocationCtx.GetEnhancedLogger()
	var clientID string
	var err error
	if target.userScope {
		previous, loadErr := machinecredential.LoadIdentity(config)
		//nolint:errcheck // a failed read still names the layer it stopped at
		_, layer, _ := configuration.GetWithLayer(config, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
		if (loadErr == nil && previous.System) || (loadErr != nil && layer == machinecredential.SystemLayer) {
			return func() {}
		}
		clientID, err = previous.ClientID, loadErr
	} else {
		previous, previousErr := target.systemStorage.Previous()
		clientID, err = previous.ClientID, previousErr
	}
	switch {
	case err == nil:
		return func() { logger.Warn().Msgf("replaced the credential of client %s", clientID) }
	case !errors.Is(err, machinecredential.ErrNotEnrolled):
		return func() { logger.Warn().Err(err).Msg("replaced a stored machine credential that could not be read") }
	}
	return func() {}
}

// enrollWithFleetKey calls readFleetKey only once the machine's identifiers are known, so a machine
// without them fails the same way whichever flag holds the key.
func enrollWithFleetKey(ctx context.Context, runtimeInfo runtimeinfo.RuntimeInfo, httpClient *http.Client, apiURL string, readFleetKey func() (*ecdsa.PrivateKey, error)) (machineenrollment.Enrollment, error) {
	if runtimeInfo == nil {
		return machineenrollment.Enrollment{}, errors.New("failed finding the identifiers of this machine: the application provides no runtime information")
	}
	machine, err := runtimeInfo.GetMachineID()
	// Only the serial number is sent for now, for the initial rollout. Later this will either send the
	// derived machine id or the whole runtimeinfo.Machine and let the backend decide.
	// A usable machine can come with an error; see runtimeinfo.RuntimeInfo.
	if err != nil && (machine.SerialNumber == "" || errors.Is(err, runtimeinfo.ErrNoMachineID)) {
		return machineenrollment.Enrollment{}, fmt.Errorf("failed finding the identifiers of this machine: %w", err)
	}
	if machine.SerialNumber == "" {
		return machineenrollment.Enrollment{}, errors.New("failed finding the identifiers of this machine: no serial number is known")
	}
	fleetKey, err := readFleetKey()
	if err != nil {
		return machineenrollment.Enrollment{}, err
	}
	identifiers := []machineenrollment.Identifier{{Type: machineenrollment.IdentifierTypeSerialNumber, Value: machine.SerialNumber}}
	return machineenrollment.EnrollWithFleetKey(ctx, httpClient, apiURL, fleetKey, identifiers, time.Now())
}

// warnIfReadableByOthers logs when other users of this system can read the fleet key. It does not
// refuse the key: a container secret mount can't be chmod'ed, and ReadFleetKeyFile reports a file
// that can't be read at all.
func warnIfReadableByOthers(logger *zerolog.Logger, path string) {
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 == 0 {
		return
	}
	logger.Warn().Msgf("the fleet key file is readable by other users: run chmod 600 %q, or mount a container secret with defaultMode 0400", path)
}
