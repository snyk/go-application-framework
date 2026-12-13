package analytics

import (
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/snyk/error-catalog-golang-public/snyk"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	api "github.com/snyk/go-application-framework/internal/api/analytics/2024-10-15"
	"github.com/snyk/go-application-framework/internal/constants"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/local_workflows/json_schemas"
	"github.com/snyk/go-application-framework/pkg/logging"
	"github.com/snyk/go-application-framework/pkg/networking"
)

var logger = zerolog.New(os.Stderr).With().Timestamp().Logger()

func Test_InstrumentationCollector(t *testing.T) {
	t.Run("it should construct a V2 instrumentation object", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic)
		assert.NoError(t, err)

		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it sets the userAgent application data", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		mockUserAgent := networking.UserAgentInfo{}
		mockUserAgent.App = "snyk-ls"
		mockUserAgent.AppVersion = "v20240515.190857"

		expectedV2InstrumentationObject.Data.Attributes.Runtime.Application = &api.Application{
			Name:    mockUserAgent.App,
			Version: mockUserAgent.AppVersion,
		}

		ic.SetUserAgent(mockUserAgent)
		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic)
		assert.NoError(t, err)

		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it sets the userAgent environment data", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		mockUserAgent := networking.UserAgentInfo{}
		mockUserAgent.IntegrationEnvironment = "VScode"
		mockUserAgent.IntegrationEnvironmentVersion = "1.89"

		expectedV2InstrumentationObject.Data.Attributes.Runtime.Environment = &api.Environment{
			Name:    mockUserAgent.IntegrationEnvironment,
			Version: mockUserAgent.IntegrationEnvironmentVersion,
		}

		ic.SetUserAgent(mockUserAgent)
		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic)
		assert.NoError(t, err)

		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it sets the userAgent integration data", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		mockUserAgent := networking.UserAgentInfo{}
		mockUserAgent.Integration = "Snyk Security plugin for VSCode"
		mockUserAgent.IntegrationVersion = "v2.70"

		expectedV2InstrumentationObject.Data.Attributes.Runtime.Integration = &api.Integration{
			Name:    mockUserAgent.Integration,
			Version: mockUserAgent.IntegrationVersion,
		}

		ic.SetUserAgent(mockUserAgent)
		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic)
		assert.NoError(t, err)

		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it sets the userAgent platform data", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		mockUserAgent := networking.UserAgentInfo{}
		mockUserAgent.OS = "macos"
		mockUserAgent.Arch = "arm64"

		expectedV2InstrumentationObject.Data.Attributes.Runtime.Platform = &api.Platform{
			Os:   mockUserAgent.OS,
			Arch: mockUserAgent.Arch,
		}

		ic.SetUserAgent(mockUserAgent)
		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic)
		assert.NoError(t, err)

		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it sets the userAgent performance data", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		mockDuration := 10 * time.Millisecond

		expectedV2InstrumentationObject.Data.Attributes.Runtime.Performance = &api.Performance{
			DurationMs: mockDuration.Milliseconds(),
		}

		ic.SetDuration(mockDuration)
		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic)
		assert.NoError(t, err)

		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it should collect interaction errors", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		mockError := fmt.Errorf("oops")
		ic.AddError(mockError)

		snykError := snyk.NewBadRequestError("")
		ic.AddError(snykError)

		expectedV2InstrumentationObject.Data.Attributes.Interaction.Errors = toInteractionErrors([]error{mockError, snykError})
		assert.Equal(t, 1, len(*expectedV2InstrumentationObject.Data.Attributes.Interaction.Errors))

		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic)
		assert.NoError(t, err)

		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it should report the request path and extension name of an interaction error", func(t *testing.T) {
		ic := setupBaseCollector(t)
		ic.AddError(fmt.Errorf("wrapped: %w", snyk.NewBadRequestError("",
			snyk_errors.WithMeta(constants.ERROR_META_KEY_REQUEST_PATH, "/rest/orgs/123/projects"),
			snyk_errors.WithMeta(constants.ERROR_META_KEY_EXTENSION_NAME, "code.test"),
		)))

		actual, err := GetV2InstrumentationObject(ic)
		require.NoError(t, err)

		errs := *actual.Data.Attributes.Interaction.Errors
		require.Len(t, errs, 1)
		require.NotNil(t, errs[0].Url)
		assert.Equal(t, "/rest/orgs/123/projects", *errs[0].Url)
		require.NotNil(t, errs[0].Extension)
		assert.Equal(t, "code.test", *errs[0].Extension)
	})

	t.Run("it should omit url and extension of an interaction error without usable meta", func(t *testing.T) {
		metas := map[string]map[string]any{
			"missing":    nil,
			"empty":      {constants.ERROR_META_KEY_REQUEST_PATH: "", constants.ERROR_META_KEY_EXTENSION_NAME: ""},
			"non-string": {constants.ERROR_META_KEY_REQUEST_PATH: 42, constants.ERROR_META_KEY_EXTENSION_NAME: true},
		}
		for name, meta := range metas {
			t.Run(name, func(t *testing.T) {
				ic := setupBaseCollector(t)
				snykError := snyk.NewBadRequestError("")
				snykError.Meta = meta
				ic.AddError(snykError)

				actual, err := GetV2InstrumentationObject(ic)
				require.NoError(t, err)

				errs := *actual.Data.Attributes.Interaction.Errors
				require.Len(t, errs, 1)
				assert.Nil(t, errs[0].Url)
				assert.Nil(t, errs[0].Extension)

				actualJson, err := json.Marshal(errs[0])
				require.NoError(t, err)
				assert.NotContains(t, string(actualJson), `"url"`)
				assert.NotContains(t, string(actualJson), `"extension"`)
			})
		}
	})

	t.Run("it should scrub REDACTION_TERMS from interaction error urls when WithConfiguration is supplied", func(t *testing.T) {
		cfg := configuration.NewInMemory()
		cfg.Set(logging.REDACTION_TERMS, []string{"acme-internal"})

		ic := setupBaseCollector(t)
		ic.AddError(snyk.NewBadRequestError("",
			snyk_errors.WithMeta(constants.ERROR_META_KEY_REQUEST_PATH, "/rest/orgs/acme-internal/projects"),
		))

		scrubbed, err := GetV2InstrumentationObject(ic, WithConfiguration(cfg))
		require.NoError(t, err)
		scrubbedErrs := *scrubbed.Data.Attributes.Interaction.Errors
		require.Len(t, scrubbedErrs, 1)
		require.NotNil(t, scrubbedErrs[0].Url)
		assert.Equal(t, "/rest/orgs/***/projects", *scrubbedErrs[0].Url)

		unscrubbed, err := GetV2InstrumentationObject(ic)
		require.NoError(t, err)
		unscrubbedErrs := *unscrubbed.Data.Attributes.Interaction.Errors
		require.Len(t, unscrubbedErrs, 1)
		require.NotNil(t, unscrubbedErrs[0].Url)
		assert.Equal(t, "/rest/orgs/acme-internal/projects", *unscrubbedErrs[0].Url)
	})

	t.Run("it should scrub interaction error urls with the default dictionary when WithConfiguration is omitted", func(t *testing.T) {
		u, err := user.Current()
		require.NoError(t, err)

		ic := setupBaseCollector(t)
		ic.AddError(snyk.NewBadRequestError("",
			snyk_errors.WithMeta(constants.ERROR_META_KEY_REQUEST_PATH, "/rest/"+u.Username),
		))

		actual, err := GetV2InstrumentationObject(ic)
		require.NoError(t, err)
		errs := *actual.Data.Attributes.Interaction.Errors
		require.Len(t, errs, 1)
		require.NotNil(t, errs[0].Url)
		assert.Equal(t, "/rest/***", *errs[0].Url)
	})

	t.Run("scrubErrorUrls should leave its input slice unchanged", func(t *testing.T) {
		url := "/rest/token=abcdef123456"
		input := []api.InteractionError{{Url: &url}}

		scrubbed := scrubErrorUrls(input, logging.GetScrubDictFromConfig(configuration.NewWithOpts()))

		assert.Equal(t, "/rest/token=***", *scrubbed[0].Url)
		assert.Same(t, &url, input[0].Url)
		assert.Equal(t, "/rest/token=abcdef123456", url)
	})

	t.Run("it should support all interaction extension types", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		ic.AddExtension("integers", 123)
		ic.AddExtension("booleans", true)

		mockExtension := map[string]interface{}{
			"strings":  "hello world",
			"integers": 123,
			"booleans": true,
		}

		expectedV2InstrumentationObject.Data.Attributes.Interaction.Extension = &mockExtension

		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic)
		assert.NoError(t, err)
		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it should sanitize potential PII data put in the extension type", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		ic.AddExtension("password", "hunter2")

		mockExtension := map[string]interface{}{
			"strings":  "hello world",
			"password": "***",
		}

		expectedV2InstrumentationObject.Data.Attributes.Interaction.Extension = &mockExtension

		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic, WithLogger(&logger))
		assert.NoError(t, err)
		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it should shape-scrub secret-shaped extension values when WithConfiguration is supplied", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		ic.AddExtension("note", "Bearer abcdef123456")

		mockExtension := map[string]interface{}{
			"strings": "hello world",
			"note":    "Bearer ***",
		}

		expectedV2InstrumentationObject.Data.Attributes.Interaction.Extension = &mockExtension

		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic, WithLogger(&logger), WithConfiguration(configuration.NewInMemory()))
		assert.NoError(t, err)
		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it should not stack-overflow when a shape-scrubbed extension value contains a cycle", func(t *testing.T) {
		ic := setupBaseCollector(t)

		cyclic := map[string]interface{}{"note": "Bearer abcdef123456"}
		cyclic["self"] = cyclic
		ic.AddExtension("cyclic", cyclic)

		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic, WithLogger(&logger), WithConfiguration(configuration.NewInMemory()))
		assert.NoError(t, err)

		extension := *actualV2InstrumentationObject.Data.Attributes.Interaction.Extension
		cyclicResult, ok := extension["cyclic"].(map[string]interface{})
		assert.True(t, ok)
		assert.Equal(t, "Bearer ***", cyclicResult["note"])
		assert.Nil(t, cyclicResult["self"])
	})

	t.Run("it should not redact unrelated extension values that merely share a substring with a scrubbed secret", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		ic.AddExtension("detail", "Bearer abcdef123456")
		ic.AddExtension("note", "unrelated log message mentioning abcdef123456 in passing")

		mockExtension := map[string]interface{}{
			"strings": "hello world",
			"detail":  "Bearer ***",
			"note":    "unrelated log message mentioning abcdef123456 in passing",
		}

		expectedV2InstrumentationObject.Data.Attributes.Interaction.Extension = &mockExtension

		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic, WithLogger(&logger), WithConfiguration(configuration.NewInMemory()))
		assert.NoError(t, err)
		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it should redact a static term embedded in freeform extension text without corrupting or under-redacting it", func(t *testing.T) {
		// Extension leaves are scrubbed via ScrubValue, not Scrub: a term adjacent to `:`/`,` or
		// fused to a digit must still be redacted verbatim, with no JSON-value quoting or digit-fusion skip.
		// Uses AUTHENTICATION_TOKEN rather than REDACTION_TERMS because REDACTION_TERMS is now
		// whole-word only and would no longer match "1000" fused inside "10001234".
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		cfg := configuration.NewInMemory()
		cfg.Set(configuration.AUTHENTICATION_TOKEN, "1000")

		ic.AddExtension("note", "port:1000,timeout:3000")
		ic.AddExtension("adjacent", "trace id 10001234 seen")

		mockExtension := map[string]interface{}{
			"strings":  "hello world",
			"note":     "port:***,timeout:3000",
			"adjacent": "trace id ***1234 seen",
		}

		expectedV2InstrumentationObject.Data.Attributes.Interaction.Extension = &mockExtension

		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic, WithLogger(&logger), WithConfiguration(cfg))
		assert.NoError(t, err)
		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it should redact REDACTION_TERMS only at word boundaries in string extension values", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		cfg := configuration.NewInMemory()
		cfg.Set(logging.REDACTION_TERMS, []string{"request"})

		ic.AddExtension("note", "no_relevant_request")
		ic.AddExtension("adjacent", "request pending")

		mockExtension := map[string]interface{}{
			"strings":  "hello world",
			"note":     "no_relevant_request",
			"adjacent": "*** pending",
		}

		expectedV2InstrumentationObject.Data.Attributes.Interaction.Extension = &mockExtension

		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic, WithLogger(&logger), WithConfiguration(cfg))
		assert.NoError(t, err)
		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it should not corrupt sibling fields when a short-form-keyed extension value is a nested object", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		ic.AddExtension("p", map[string]interface{}{"nested": "obj"})
		ic.AddExtension("tail", "keep")

		mockExtension := map[string]interface{}{
			"strings": "hello world",
			"p":       map[string]interface{}{"nested": "obj"},
			"tail":    "keep",
		}

		expectedV2InstrumentationObject.Data.Attributes.Interaction.Extension = &mockExtension

		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic, WithLogger(&logger), WithConfiguration(configuration.NewInMemory()))
		assert.NoError(t, err)
		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it should leave secret-shaped extension values untouched when WithConfiguration is omitted", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		ic.AddExtension("note", "Bearer abcdef123456")

		mockExtension := map[string]interface{}{
			"strings": "hello world",
			"note":    "Bearer abcdef123456",
		}

		expectedV2InstrumentationObject.Data.Attributes.Interaction.Extension = &mockExtension

		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic, WithLogger(&logger))
		assert.NoError(t, err)
		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it should remove the extension object gracefully if sanitation fails ", func(t *testing.T) {
		ic := setupBaseCollector(t)
		expectedV2InstrumentationObject := buildExpectedBaseObject(t)

		circularRef := make(map[string]interface{})
		circularRef["self"] = circularRef
		ic.AddExtension("circular", circularRef)

		expectedV2InstrumentationObject.Data.Attributes.Interaction.Extension = nil

		actualV2InstrumentationObject, err := GetV2InstrumentationObject(ic, WithLogger(&logger))
		assert.NoError(t, err)
		expectedV2InstrumentationJson, err := json.Marshal(expectedV2InstrumentationObject)
		assert.NoError(t, err)
		actualV2InstrumentationJson, err := json.Marshal(actualV2InstrumentationObject)
		assert.NoError(t, err)

		assert.JSONEq(t, string(expectedV2InstrumentationJson), string(actualV2InstrumentationJson))
	})

	t.Run("it should get the category vector", func(t *testing.T) {
		ic := setupBaseCollector(t)

		mockCategory := []string{"code", "test"}
		actualCategory := ic.GetCategory()
		assert.Equal(t, mockCategory, actualCategory)
	})
}

// Test_GetV2InstrumentationObject_KeepsBareJSONScalarsWhenUsernameMatches is the v2 public-path
// acceptance check: an extension scalar (number or bool) equal to the current user's
// name or home segment must keep its JSON type, while the same text inside a string is still redacted.
func Test_GetV2InstrumentationObject_KeepsBareJSONScalarsWhenUsernameMatches(t *testing.T) {
	orig := currentUser
	t.Cleanup(func() { currentUser = orig })

	t.Run("numeric username", func(t *testing.T) {
		currentUser = func() (*user.User, error) {
			return &user.User{Username: "2", HomeDir: "/home/2"}, nil
		}
		ic := setupBaseCollector(t)
		ic.AddExtension("exitcode", 2)
		ic.AddExtension("d", []int{2, 3})
		ic.AddExtension("note", "exit 2")

		actual, err := GetV2InstrumentationObject(ic)
		require.NoError(t, err)
		ext := *actual.Data.Attributes.Interaction.Extension
		assert.Equal(t, float64(2), ext["exitcode"])
		assert.Equal(t, []any{float64(2), float64(3)}, ext["d"])
		assert.Equal(t, "exit ***", ext["note"])
	})

	t.Run("boolean username", func(t *testing.T) {
		currentUser = func() (*user.User, error) {
			return &user.User{Username: "true", HomeDir: "/home/true"}, nil
		}
		ic := setupBaseCollector(t)
		ic.AddExtension("c", true)

		actual, err := GetV2InstrumentationObject(ic)
		require.NoError(t, err)
		ext := *actual.Data.Attributes.Interaction.Extension
		assert.Equal(t, true, ext["c"])
	})
}

func setupBaseCollector(t *testing.T) InstrumentationCollector {
	t.Helper()

	ic := NewInstrumentationCollector()
	ic.SetInteractionId("interactionID")
	ic.SetTimestamp(time.Now())
	ic.SetStage("cicd")
	ic.SetType("analytics")
	ic.SetInteractionType("Scan done")
	ic.SetCategory([]string{"code", "test"})
	ic.SetStatus(Success)
	ic.SetTestSummary(*json_schemas.NewTestSummary("sast", ""))
	ic.SetTargetId("targetID")
	ic.AddExtension("strings", "hello world")
	ic.SetTimestamp(time.Date(2025, 1, 01, 0, 0, 0, 0, time.UTC))

	return ic
}

func TestAddExtension_ConcurrentSafe(t *testing.T) {
	ic := NewInstrumentationCollector()
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			ic.AddExtension(fmt.Sprintf("key%d", n), n)
		}(i)
	}
	wg.Wait()
}

// Helper function to build the expected response object
func buildExpectedBaseObject(t *testing.T) api.AnalyticsRequestBody {
	t.Helper()

	mockInteractionId := "interactionID"
	mockStage := "cicd"
	mockInstrumentationType := "analytics"
	mockInteractionType := "Scan done"
	mockCategory := []string{"code", "test"}
	mockStatus := Success
	mockTestSummary := json_schemas.NewTestSummary("sast", "")
	mockTargetId := "targetID"
	mockExtension := map[string]interface{}{"strings": "hello world"}

	stage := toInteractionStage(mockStage)
	expected := api.AnalyticsRequestBody{
		Data: api.AnalyticsData{
			Type: mockInstrumentationType,
			Attributes: api.AnalyticsAttributes{
				Interaction: api.Interaction{
					Categories:  &mockCategory,
					Errors:      &[]api.InteractionError{},
					Extension:   &mockExtension,
					Id:          mockInteractionId,
					Results:     toInteractionResults(mockTestSummary),
					Stage:       &stage,
					Status:      string(mockStatus),
					Target:      api.Target{Id: mockTargetId},
					TimestampMs: time.Date(2025, 1, 01, 0, 0, 0, 0, time.UTC).UnixMilli(),
					Type:        mockInteractionType,
				},
				Runtime: &api.Runtime{},
			},
		},
	}

	return expected
}
