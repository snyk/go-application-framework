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
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/pflag"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/internal/machineid/identity"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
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
)

const (
	storeTimeout          = 30 * time.Second
	storageLockRetryDelay = 100 * time.Millisecond
)

var WORKFLOWID_MACHINE_ENROLL workflow.Identifier = workflow.NewWorkflowIdentifier(machineEnrollWorkflowName)

// InitMachineEnrollWorkflow initializes the machine.enroll workflow before registering it with the engine.
func InitMachineEnrollWorkflow(engine workflow.Engine) error {
	flags := pflag.NewFlagSet(machineEnrollWorkflowName, pflag.ExitOnError)
	flags.String(flagDeviceToken, "", "single-use device token issued for this machine")
	flags.String(flagFleetKey, "", "fleet key registered for this machine, as its PEM file encoded in base64; other users of this system may see a command line argument")
	flags.String(flagFleetKeyFile, "", "path to the PEM file of a fleet key registered for this machine")
	flags.Bool(jsonFlag, false, "output the client id, enrolled machine id and key id in json format")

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
	if err := checkCredentialStorage(invocationCtx.Context(), storeTimeout, config); err != nil {
		return nil, err
	}

	// The host's error handler would replace the service's error response, which carries the
	// enrollment error code, with an error catalog error.
	networkAccess := invocationCtx.GetNetworkAccess().Clone()
	networkAccess.AddErrorHandler(nil)
	httpClient := networkAccess.GetUnauthorizedHttpClient()
	apiURL := config.GetString(configuration.API_URL)
	// The device token is single-use and the client key enrolls once: a replay after the server
	// consumed them fails and orphans the client it created.
	ctx := middleware.WithoutRetry(invocationCtx.Context())

	var enrollment machineenrollment.Enrollment
	var err error
	if deviceToken != "" {
		enrollment, err = machineenrollment.EnrollWithDeviceToken(ctx, httpClient, apiURL, deviceToken, time.Now())
	} else {
		readFleetKey := func() (*ecdsa.PrivateKey, error) { return machineenrollment.DecodeFleetKey(fleetKey) }
		if fleetKeyFile != "" {
			readFleetKey = func() (*ecdsa.PrivateKey, error) {
				warnIfReadableByOthers(invocationCtx.GetEnhancedLogger(), fleetKeyFile)
				return machineenrollment.ReadFleetKeyFile(fleetKeyFile)
			}
		}
		enrollment, err = enrollWithFleetKey(ctx, invocationCtx.GetEnhancedLogger(), invocationCtx.GetRuntimeInfo(), httpClient, apiURL, readFleetKey)
	}
	if err != nil {
		return nil, err
	}

	logReplacement := replacedCredentialLogger(invocationCtx, config)
	credential := machinecredential.Credential{ClientID: enrollment.ClientID, Key: enrollment.Key}
	if err = storeEnrollment(invocationCtx.Context(), storeTimeout, config, credential, deviceToken != ""); err != nil {
		return nil, err
	}
	logReplacement()
	// Workflows run on a clone, so the engine's own configuration would not see the credential
	// until the next start.
	engineConfig := invocationCtx.GetEngine().GetConfiguration()
	if engineConfig != config {
		if err = machinecredential.Publish(engineConfig, credential); err != nil {
			return nil, err
		}
	}
	if err = forgetUserToken(invocationCtx.Context(), storeTimeout, invocationCtx.GetEnhancedLogger(), config, engineConfig); err != nil {
		return nil, fmt.Errorf("enrolled as client %s, but the token stored by `snyk auth` could not be removed and will be used instead of the machine credential; remove the stored token instead of enrolling again: %w", credential.ClientID, err)
	}
	return enrollmentData(enrollment, config.GetBool(jsonFlag))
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

func storeEnrollment(ctx context.Context, timeout time.Duration, config configuration.Configuration, credential machinecredential.Credential, usedDeviceToken bool) error {
	// The client exists already: an interrupted invocation must not orphan it, and another process's
	// lock must not hold this one forever. WithoutCancel only helps if the host does not exit on SIGINT.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	err := machinecredential.Save(ctx, config, credential)
	if err != nil {
		return storeFailure(credential.ClientID, usedDeviceToken, err)
	}
	return nil
}

// forgetUserToken removes the token a person logged in with from the storage and from both in-memory
// views, so the enrolled machine authenticates as itself from now on. Like machinecredential.Clear it
// writes through the storage under its lock. Authenticators constructed before this keep their token
// object until they refresh it.
func forgetUserToken(ctx context.Context, timeout time.Duration, logger *zerolog.Logger, config, engineConfig configuration.Configuration) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	storage := config.GetStorage()
	if err := storage.Lock(ctx, storageLockRetryDelay); err != nil {
		return fmt.Errorf("failed locking the configuration storage: %w", err)
	}
	defer func() { _ = storage.Unlock() }() //nolint:errcheck // nothing to do about a failed unlock

	// The key is usually persisted, so these Sets may write an empty value; the deletion must come last.
	config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, "")
	engineConfig.Set(auth.CONFIG_KEY_OAUTH_TOKEN, "")
	if err := storage.Set(auth.CONFIG_KEY_OAUTH_TOKEN, struct{}{}); err != nil {
		return err
	}
	logger.Debug().Msg("removed the user token stored by `snyk auth`, if there was one")
	return nil
}

func storeFailure(clientID string, usedDeviceToken bool, cause error) error {
	if usedDeviceToken {
		return fmt.Errorf("enrolled as client %s but the credential could not be stored; the single-use device token is spent, so ask an admin to revoke the client before enrolling again: %w", clientID, cause)
	}
	return fmt.Errorf("enrolled as client %s but the credential could not be stored; the enrollment service created a client for this machine, which an admin may want to revoke: %w", clientID, cause)
}

// replacedCredentialLogger reads the stored credential now, as storing overwrites it, and returns the
// function that logs its replacement. It never blocks enrolling: a stored credential that can't be
// read is replaced too.
func replacedCredentialLogger(invocationCtx workflow.InvocationContext, config configuration.Configuration) func() {
	logger := invocationCtx.GetEnhancedLogger()
	previous, err := machinecredential.LoadIdentity(config)
	switch {
	case err == nil:
		return func() { logger.Warn().Msgf("replaced the credential of client %s", previous.ClientID) }
	case !errors.Is(err, machinecredential.ErrNotEnrolled):
		return func() { logger.Warn().Err(err).Msg("replaced a stored machine credential that could not be read") }
	}
	return func() {}
}

// enrollWithFleetKey calls readFleetKey only once the machine's identifiers are known, so a machine
// without them fails the same way whichever flag holds the key.
func enrollWithFleetKey(ctx context.Context, logger *zerolog.Logger, runtimeInfo runtimeinfo.RuntimeInfo, httpClient *http.Client, apiURL string, readFleetKey func() (*ecdsa.PrivateKey, error)) (machineenrollment.Enrollment, error) {
	identifiers, err := fleetKeyIdentifiers(logger, runtimeInfo)
	if err != nil {
		return machineenrollment.Enrollment{}, fmt.Errorf("failed finding the identifiers of this machine: %w", err)
	}
	fleetKey, err := readFleetKey()
	if err != nil {
		return machineenrollment.Enrollment{}, err
	}
	return machineenrollment.EnrollWithFleetKey(ctx, httpClient, apiURL, fleetKey, identifiers, time.Now())
}

// entraDeviceID reads the machine's Microsoft Entra device ID. Tests replace it, so that the join state
// of the machine running them doesn't change what they send.
var entraDeviceID = identity.EntraDeviceID

// fleetKeyIdentifiers returns every identifier of the machine that is known: its serial number and its
// Microsoft Entra device ID. The machine was registered with one of them, and the enrollment service
// finds it by any. Without either, it returns why each is unknown. A failure to read one of them is
// logged when the other names the machine.
func fleetKeyIdentifiers(logger *zerolog.Logger, runtimeInfo runtimeinfo.RuntimeInfo) ([]machineenrollment.Identifier, error) {
	serial, serialErr := serialNumber(runtimeInfo)
	entraID, entraErr := entraDeviceID()

	var identifiers []machineenrollment.Identifier
	if serial != "" {
		identifiers = append(identifiers, machineenrollment.Identifier{Type: machineenrollment.IdentifierTypeSerialNumber, Value: serial})
	}
	if entraID != "" {
		identifiers = append(identifiers, machineenrollment.Identifier{Type: machineenrollment.IdentifierTypeEntraDeviceID, Value: entraID})
	}
	if len(identifiers) == 0 {
		return nil, errors.Join(serialErr, entraErr)
	}
	if serial == "" {
		logger.Debug().Err(serialErr).Msg("enrolling with the Microsoft Entra device ID alone, as the serial number is unknown")
	}
	if entraErr != nil {
		logger.Debug().Err(entraErr).Msg("enrolling without the Microsoft Entra device ID, which could not be read")
	}
	return identifiers, nil
}

// serialNumber returns the machine's serial number from the application's runtime information, or the
// error saying why it is unknown. A usable machine can come with an error; see runtimeinfo.RuntimeInfo.
func serialNumber(runtimeInfo runtimeinfo.RuntimeInfo) (string, error) {
	if runtimeInfo == nil {
		return "", errors.New("the application provides no runtime information")
	}
	machine, err := runtimeInfo.GetMachineID()
	if err != nil && (machine.SerialNumber == "" || errors.Is(err, runtimeinfo.ErrNoMachineID)) {
		return "", err
	}
	if machine.SerialNumber == "" {
		return "", errors.New("no serial number is known")
	}
	return machine.SerialNumber, nil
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
