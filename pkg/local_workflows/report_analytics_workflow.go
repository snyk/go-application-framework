package localworkflows

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/spf13/pflag"
	"github.com/xeipuuv/gojsonschema"

	api "github.com/snyk/go-application-framework/internal/api/analytics/2024-10-15"
	"github.com/snyk/go-application-framework/internal/osname"
	"github.com/snyk/go-application-framework/internal/proxy"
	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
	"github.com/snyk/go-application-framework/pkg/instrumentation"
	"github.com/snyk/go-application-framework/pkg/local_workflows/json_schemas"
	"github.com/snyk/go-application-framework/pkg/networking"
	"github.com/snyk/go-application-framework/pkg/networking/middleware"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

var (
	WORKFLOWID_REPORT_ANALYTICS  workflow.Identifier = workflow.NewWorkflowIdentifier(reportAnalyticsWorkflowName)
	scanDoneSchemaLoader         gojsonschema.JSONLoader
	analyticsV2SchemaLoader      gojsonschema.JSONLoader
	reportAnalyticsWorkflowMutex sync.RWMutex = sync.RWMutex{}
	proxyForRequest                           = proxy.FromEnvironment
)

const (
	reportAnalyticsWorkflowName      = "analytics.report"
	reportAnalyticsInputDataFlagName = "inputData"
	reportAnalyticsAPIVersion        = "2024-10-15"
)

// InitReportAnalyticsWorkflow initializes the reportAnalytics workflow before registering it with the engine.
func InitReportAnalyticsWorkflow(engine workflow.Engine) error {
	reportAnalyticsWorkflowMutex.Lock()
	defer reportAnalyticsWorkflowMutex.Unlock()
	// initialize workflow configuration
	params := pflag.NewFlagSet(reportAnalyticsWorkflowName, pflag.ExitOnError)
	params.StringP(reportAnalyticsInputDataFlagName, "i", "", "Input data containing scan done event")
	params.Bool(configuration.FLAG_EXPERIMENTAL, false, "enable experimental analytics report command")

	// load json schema for scan done event
	scanDoneSchemaLoader = gojsonschema.NewStringLoader(json_schemas.ScanDoneEventSchema)
	// load json schema for V2 analytics event
	analyticsV2SchemaLoader = gojsonschema.NewStringLoader(json_schemas.AnalyticsV2EventSchema)

	// register workflow with engine
	result, err := engine.Register(WORKFLOWID_REPORT_ANALYTICS, workflow.ConfigurationOptionsFromFlagset(params), reportAnalyticsEntrypoint)

	// don't display in help
	result.SetVisibility(false)
	return err
}

// reportAnalyticsEntrypoint is the entry point for the reportAnalytics workflow.
func reportAnalyticsEntrypoint(invocationCtx workflow.InvocationContext, inputData []workflow.Data) ([]workflow.Data, error) {
	reportAnalyticsWorkflowMutex.RLock()
	defer reportAnalyticsWorkflowMutex.RUnlock()

	// get necessary objects from invocation context
	config := invocationCtx.GetConfiguration()
	logger := invocationCtx.GetEnhancedLogger()

	if !config.GetBool(configuration.FLAG_EXPERIMENTAL) {
		return nil, fmt.Errorf("set `--experimental` flag to enable analytics report command")
	}

	send, sendErr := analyticsEndpoint(config)

	commandLineInput := config.GetString(reportAnalyticsInputDataFlagName)
	if commandLineInput != "" {
		logger.Printf("adding command line input")
		data := workflow.NewData(
			workflow.NewTypeIdentifier(WORKFLOWID_REPORT_ANALYTICS, reportAnalyticsWorkflowName),
			"application/json",
			[]byte(commandLineInput),
			workflow.WithLogger(logger),
		)
		inputData = append(inputData, data)
	}

	var err error
	for i, input := range inputData {
		logger.Printf("[%d] Processing element", i)

		payload, ok := input.GetPayload().([]byte)
		if !ok {
			return nil, fmt.Errorf("invalid payload type: %T", input.GetPayload())
		}

		version := 2
		documentLoader := gojsonschema.NewBytesLoader(payload)

		// check if payload is an analyticsV2 event
		result, validationErr := gojsonschema.Validate(analyticsV2SchemaLoader, documentLoader)

		if validationErr != nil {
			e := fmt.Errorf("analyticsV2Event error validating input at index %d: %w", i, validationErr)
			return nil, e
		}

		if !result.Valid() {
			// check if payload is a scanDone event (v1 analytics)
			result, validationErr = gojsonschema.Validate(scanDoneSchemaLoader, documentLoader)

			if validationErr != nil {
				e := fmt.Errorf("scanDoneEvent error validating input at index %d: %w", i, validationErr)
				return nil, e
			}

			if !result.Valid() {
				e := fmt.Errorf("scanDoneEvent at index: %d failed validation with errors: %v", i, result.Errors())
				return nil, e
			}

			version = 1
		}

		logger.Printf("[%d] Schema Version: %d", i, version)

		if version == 1 {
			// convert scanDoneEvent payload to AnalyticsV2 payload
			input, err = instrumentScanDoneEvent(invocationCtx, input)
			if err != nil {
				logger.Printf("Error converting v1 -> v2: %v\n", err)
				return nil, err
			}
		}

		input = enrichV2Event(invocationCtx, input)

		logger.Printf("[%d] Data: %s", i, input.GetPayload())

		if sendErr != nil {
			return nil, sendErr
		}

		// send to V2 analytics endpoint
		callErr := callEndpoint(invocationCtx, input, send)
		if callErr != nil {
			err := fmt.Errorf("error calling endpoint for input at index %d: %w", i, callErr)
			return nil, err
		}
	}
	return nil, nil
}

// sendAnalytics posts one event with the generated analytics client.
type sendAnalytics func(ctx context.Context, client *api.Client, contentType string, body io.Reader) (*http.Response, error)

// analyticsEndpoint returns the analytics endpoint of the organization, or of the tenant when there is no organization.
func analyticsEndpoint(config configuration.Configuration) (sendAnalytics, error) {
	orgID, orgErr := config.GetStringWithError(configuration.ORGANIZATION)
	if orgErr == nil && orgID != "" {
		orgUUID, err := uuid.Parse(orgID)
		if err != nil {
			return nil, fmt.Errorf("the organization to send analytics to is not a UUID: %w", err)
		}
		return func(ctx context.Context, client *api.Client, contentType string, body io.Reader) (*http.Response, error) {
			return client.CreateAnalyticsWithBody(ctx, orgUUID, &api.CreateAnalyticsParams{Version: reportAnalyticsAPIVersion}, contentType, body)
		}, nil
	}

	// unlike GetStringWithError, GetWithError reports no error for an unset tenant
	tenantValue, tenantErr := config.GetWithError(configuration.TENANT)
	tenantID, isString := tenantValue.(string)
	if tenantErr != nil || !isString || tenantID == "" {
		return nil, errors.Join(errors.New("no organization or tenant to send analytics to"), orgErr, tenantErr)
	}
	tenantUUID, err := uuid.Parse(tenantID)
	if err != nil {
		return nil, fmt.Errorf("the tenant to send analytics to is not a UUID: %w", err)
	}
	return func(ctx context.Context, client *api.Client, contentType string, body io.Reader) (*http.Response, error) {
		return client.CreateTenantAnalyticsWithBody(ctx, tenantUUID, &api.CreateTenantAnalyticsParams{Version: reportAnalyticsAPIVersion}, contentType, body)
	}, nil
}

// enrichV2Event adds the runtime fields GAF knows to a v2 event without overwriting values the producer set.
func enrichV2Event(invocationCtx workflow.InvocationContext, input workflow.Data) workflow.Data {
	logger := invocationCtx.GetEnhancedLogger()
	payload, ok := input.GetPayload().([]byte)
	if !ok {
		return input
	}

	var body api.AnalyticsRequestBody
	decoder := json.NewDecoder(bytes.NewReader(payload))
	// keeps the numbers in the extension and results maps exact
	decoder.UseNumber()
	if err := decoder.Decode(&body); err != nil {
		logger.Printf("Sending the event without enrichment, failed to decode it: %v", err)
		return input
	}

	if body.Data.Attributes.Runtime == nil {
		body.Data.Attributes.Runtime = &api.Runtime{}
	}
	addMachineID(body.Data.Attributes.Runtime, invocationCtx.GetRuntimeInfo(), logger)
	addPlatformConfiguration(body.Data.Attributes.Runtime, invocationCtx.GetConfiguration(), logger)
	addOSName(body.Data.Attributes.Runtime.Platform, osname.Get())

	enriched, err := json.Marshal(body)
	if err != nil {
		logger.Printf("Sending the event without enrichment, failed to encode it: %v", err)
		return input
	}
	return workflow.NewData(input.GetIdentifier(), input.GetContentType(), enriched, workflow.WithLogger(logger))
}

func addMachineID(rt *api.Runtime, ri runtimeinfo.RuntimeInfo, logger *zerolog.Logger) {
	if ri == nil || rt.MachineId != nil {
		return
	}
	machine, err := ri.GetMachineID()
	if err != nil && !errors.Is(err, runtimeinfo.ErrNoMachineID) {
		logger.Printf("Failed to read the machine id: %v", err)
	}
	if machine.ID != "" {
		id := machine.ID
		rt.MachineId = &id
	}
}

func addPlatformConfiguration(rt *api.Runtime, config configuration.Configuration, logger *zerolog.Logger) {
	if rt.Platform == nil {
		rt.Platform = &api.Platform{Os: runtime.GOOS, Arch: runtime.GOARCH}
	}
	if rt.Platform.Configuration == nil || *rt.Platform.Configuration == nil {
		rt.Platform.Configuration = &api.PlatformConfiguration{}
	}
	platformConfig := *rt.Platform.Configuration
	setIfAbsent := func(key string, value func() any) {
		if _, found := platformConfig[key]; !found {
			platformConfig[key] = value()
		}
	}
	setIfAbsent("insecure_https", func() any { return config.GetBool(configuration.INSECURE_HTTPS) })
	setIfAbsent("fips", func() any { return config.GetBool(configuration.FIPS_ENABLED) })
	// the retry middleware makes a single attempt when the setting is below 1
	setIfAbsent("network_request_attempts", func() any { return max(config.GetInt(middleware.ConfigurationKeyRequestAttempts), 1) })
	setIfAbsent("extra_ca_certs", func() any { return config.GetString(configuration.ADD_TRUSTED_CA_FILE) != "" })
	profileName := profile.Name(config)
	setIfAbsent("profile", func() any { return profileName != "" })
	if profileName != "" {
		// tells profiles apart without sending the name itself
		setIfAbsent("profile_hash", func() any {
			sum := sha256.Sum256([]byte(profileName))
			return hex.EncodeToString(sum[:])
		})
	}
	if _, found := platformConfig["proxy"]; !found {
		proxied, err := isProxied(config.GetString(configuration.API_URL))
		if err != nil {
			logger.Printf("Leaving out the proxy configuration: %v", err)
		} else {
			platformConfig["proxy"] = proxied
		}
	}
}

func addOSName(platform *api.Platform, name string) {
	if platform.Osname == nil && name != "" {
		platform.Osname = &name
	}
}

// isProxied reports whether the proxy function of the HTTP transport routes apiURL through a proxy.
func isProxied(apiURL string) (bool, error) {
	target, err := url.Parse(apiURL)
	if err != nil {
		return false, err
	}
	proxyURL, err := proxyForRequest(&http.Request{URL: target})
	if err != nil {
		return false, err
	}
	return proxyURL != nil, nil
}

func callEndpoint(invocationCtx workflow.InvocationContext, input workflow.Data, send sendAnalytics) error {
	byteData, ok := input.GetPayload().([]byte)
	if !ok {
		return fmt.Errorf("invalid payload type: %T", input.GetPayload())
	}

	client, err := api.NewClient(
		invocationCtx.GetConfiguration().GetString(configuration.API_URL)+"/hidden",
		api.WithHTTPClient(invocationCtx.GetNetworkAccess().GetHttpClient()),
	)
	if err != nil {
		return fmt.Errorf("error creating client: %w", err)
	}

	// Use context from invocation to respect timeout/cancellation
	resp, err := send(invocationCtx.Context(), client, input.GetContentType(), bytes.NewReader(byteData))
	if err != nil {
		return fmt.Errorf("error sending request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("error sending request: %v", resp.Status)
	}

	return nil
}

func instrumentScanDoneEvent(invocationCtx workflow.InvocationContext, input workflow.Data) (workflow.Data, error) {
	logger := invocationCtx.GetEnhancedLogger()
	config := invocationCtx.GetConfiguration()

	ic := analytics.NewInstrumentationCollector()
	ic.SetInteractionId(instrumentation.AssembleUrnFromUUID(uuid.NewString()))

	var scanDoneEvent json_schemas.ScanDoneEvent
	d, ok := input.GetPayload().([]byte)
	if !ok {
		return nil, fmt.Errorf("invalid payload type: %T", input.GetPayload())
	}

	err := json.Unmarshal(d, &scanDoneEvent)
	if err != nil {
		return nil, err
	}

	if len(scanDoneEvent.Data.Attributes.Path) > 0 {
		targetId, targetIdError := instrumentation.GetTargetId(scanDoneEvent.Data.Attributes.Path, instrumentation.AutoDetectedTargetId, instrumentation.WithConfiguredRepository(config))
		if targetIdError != nil {
			logger.Printf("Failed to derive target id, %v", targetIdError)
		}
		ic.SetTargetId(targetId)
	}

	// required v2 analytics parameters
	userAgent := networking.UserAgentInfo{
		App:                           invocationCtx.GetRuntimeInfo().GetName(),
		AppVersion:                    invocationCtx.GetRuntimeInfo().GetVersion(),
		Integration:                   scanDoneEvent.Data.Attributes.IntegrationName,
		IntegrationVersion:            scanDoneEvent.Data.Attributes.IntegrationVersion,
		IntegrationEnvironment:        scanDoneEvent.Data.Attributes.IntegrationEnvironment,
		IntegrationEnvironmentVersion: scanDoneEvent.Data.Attributes.IntegrationEnvironmentVersion,
		OS:                            runtime.GOOS,
		Arch:                          runtime.GOARCH,
	}
	ic.SetUserAgent(userAgent)
	ic.SetType(scanDoneEvent.Data.Type)
	ic.SetInteractionType(scanDoneEvent.Data.Attributes.EventType)
	ic.SetTimestamp(scanDoneEvent.Data.Attributes.TimestampFinished)
	duration, err := time.ParseDuration(scanDoneEvent.Data.Attributes.DurationMs + "ms")
	if err != nil {
		logger.Printf("Error parsing duration: %v\n", err)
	}
	ic.SetDuration(duration)
	ic.SetStatus(toStatus(scanDoneEvent.Data.Attributes.Status))

	// optional v2 analytics parameters
	categories := []string{
		instrumentation.ToProductCodename(scanDoneEvent.Data.Attributes.ScanType),
		"test",
	}
	ic.SetCategory(categories)
	ic.SetStage("dev")
	ic.SetTestSummary(toTestSummary(scanDoneEvent.Data.Attributes.UniqueIssueCount, scanDoneEvent.Data.Type))
	ic.AddExtension("device_id", scanDoneEvent.Data.Attributes.DeviceId)

	data, err := analytics.GetV2InstrumentationObject(ic, analytics.WithLogger(logger))
	if err != nil {
		return nil, err
	}

	v2InstrumentationData, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}

	inputData := workflow.NewData(
		workflow.NewTypeIdentifier(WORKFLOWID_REPORT_ANALYTICS, "v2"),
		"application/json",
		v2InstrumentationData,
		workflow.WithLogger(logger),
	)

	return inputData, nil
}

func toTestSummary(uic json_schemas.UniqueIssueCount, t string) json_schemas.TestSummary {
	testSummary := json_schemas.TestSummary{
		Results: []json_schemas.TestSummaryResult{{
			Severity: "critical",
			Total:    uic.Critical,
			Open:     0,
			Ignored:  0,
		}, {
			Severity: "high",
			Total:    uic.High,
			Open:     0,
			Ignored:  0,
		}, {
			Severity: "medium",
			Total:    uic.Medium,
			Open:     0,
			Ignored:  0,
		}, {
			Severity: "low",
			Total:    uic.Low,
			Open:     0,
			Ignored:  0,
		}},
		Type: t,
	}
	return testSummary
}

func toStatus(s string) analytics.Status {
	sLC := strings.ToLower(s)
	// ScanDoneEvent does not enumerate valid statuses, so this is a best guess
	return analytics.Status(sLC)
}
