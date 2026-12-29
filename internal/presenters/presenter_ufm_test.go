package presenters_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"text/template"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/google/uuid"
	"github.com/muesli/termenv"
	"github.com/snyk/code-client-go/sarif"
	"github.com/snyk/code-client-go/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xeipuuv/gojsonschema"
	"golang.org/x/net/html"

	"github.com/snyk/go-application-framework/internal/presenters"
	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/configuration"
	localworkflows "github.com/snyk/go-application-framework/pkg/local_workflows"
	"github.com/snyk/go-application-framework/pkg/local_workflows/local_models"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
	sarif_utils "github.com/snyk/go-application-framework/pkg/utils/sarif"
	"github.com/snyk/go-application-framework/pkg/utils/target"
	"github.com/snyk/go-application-framework/pkg/utils/ufm"
)

// regenerateExpectedFiles controls whether the test loops overwrite expected
// files with the current presenter output instead of comparing.
// Flip to true here, or set UFM_REGEN=1 env var.
var regenerateExpectedFiles = os.Getenv("UFM_REGEN") == "1" || false

func validateSarifData(t *testing.T, data []byte) {
	t.Helper()

	sarifSchemaPath, err := filepath.Abs("../../internal/local_findings/source/sarif-schema-2.1.0.json")
	assert.NoError(t, err)

	sarifSchemaFile, err := os.Open(sarifSchemaPath)
	assert.NoError(t, err)

	sarifSchemaBytes, err := io.ReadAll(sarifSchemaFile)
	assert.NoError(t, err)

	sarifSchema := gojsonschema.NewBytesLoader(sarifSchemaBytes)
	assert.NotNil(t, sarifSchema)

	validationResult, err := gojsonschema.Validate(sarifSchema, gojsonschema.NewBytesLoader(data))
	assert.NoError(t, err)
	assert.NotNil(t, validationResult)
	if validationResult != nil {
		for _, validationError := range validationResult.Errors() {
			t.Log(validationError)
		}
		assert.True(t, validationResult.Valid(), "Sarif validation failed")
	}
}

// validateHTMLOutput asserts the rendered output is a structurally valid HTML document
func validateHTMLOutput(t *testing.T, data []byte) {
	t.Helper()

	doc, err := html.Parse(bytes.NewReader(data))
	require.NoError(t, err, "rendered output must parse as HTML")

	var doctypeCount, htmlCount, headCount, bodyCount, mainCount int
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		switch n.Type {
		case html.DoctypeNode:
			if strings.EqualFold(n.Data, "html") {
				doctypeCount++
			}
		case html.ElementNode:
			switch n.Data {
			case "html":
				htmlCount++
			case "head":
				headCount++
			case "body":
				bodyCount++
			case "main":
				mainCount++
			}
		default:
			// other node types (text, comments, etc.) are irrelevant to the structural checks
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)

	assert.Equal(t, 1, doctypeCount, "expected exactly one <!doctype html>")
	assert.Equal(t, 1, htmlCount, "expected exactly one <html> element")
	assert.Equal(t, 1, headCount, "expected exactly one <head> element")
	assert.Equal(t, 1, bodyCount, "expected exactly one <body> element")
	assert.Equal(t, 1, mainCount, "expected exactly one <main> element")

	// XSS canaries: verify html/template auto-escaping prevents script injection
	assertNoXSSPatterns(t, doc)
}

func assertNoXSSPatterns(t *testing.T, doc *html.Node) {
	t.Helper()

	var walkXSS func(n *html.Node)
	walkXSS = func(n *html.Node) {
		if n.Type == html.ElementNode {
			for _, attr := range n.Attr {
				if strings.HasPrefix(attr.Key, "on") {
					t.Errorf("XSS canary: found on* attribute %q on <%s>", attr.Key, n.Data)
				}
				if attr.Key == "href" {
					href := strings.TrimSpace(strings.ToLower(html.UnescapeString(attr.Val)))
					if strings.HasPrefix(href, "javascript:") || strings.HasPrefix(href, "data:") || strings.HasPrefix(href, "vbscript:") {
						t.Errorf("XSS canary: found dangerous href %q on <%s>", attr.Val, n.Data)
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walkXSS(c)
		}
	}
	walkXSS(doc)
}

// normalizeAutomationID removes project name and timestamp from automation ID
func normalizeAutomationID(run map[string]interface{}) {
	if automationDetails, ok := run["automationDetails"].(map[string]interface{}); ok {
		if id, ok := automationDetails["id"].(string); ok {
			parts := strings.Split(id, "/")
			offset := 1
			if len(parts) >= 5 {
				offset = 2
			}
			if len(parts) >= 2 {
				automationDetails["id"] = strings.Join(parts[:len(parts)-offset], "/") + "/*"
			}
		}
	}
}

// normalizeToolProperties removes tool.driver.properties (artifactsScanned missing)
// and normalizes version numbers
func normalizeToolProperties(run map[string]interface{}) {
	if tool, ok := run["tool"].(map[string]interface{}); ok {
		if driver, ok := tool["driver"].(map[string]interface{}); ok {
			normalizeRules(driver)
		}
	}
}

// normalizeRules normalizes rule properties for comparison
func normalizeRules(driver map[string]interface{}) {
	if rules, ok := driver["rules"].([]interface{}); ok {
		for _, ruleInterface := range rules {
			rule, ok := ruleInterface.(map[string]interface{})
			if !ok {
				continue
			}

			// Normalize CVSS score formatting and remove undefined values
			if props, ok := rule["properties"].(map[string]interface{}); ok {
				if secSev, ok := props["security-severity"].(string); ok {
					if secSev == "undefined" {
						// Remove undefined security-severity
						delete(props, "security-severity")
					} else if !strings.Contains(secSev, ".") {
						// Ensure consistent decimal format (e.g., "6" -> "6.0")
						props["security-severity"] = secSev + ".0"
					}
				}
			}
		}

		// Sort rules by ID for consistent comparison
		sortByID(rules)
		driver["rules"] = rules
	}
}

// normalizeResults normalizes result messages for comparison
func normalizeResults(run map[string]interface{}) {
	if results, ok := run["results"].([]interface{}); ok {
		// Sort results by ruleId for consistent comparison
		sortByRuleID(results)
		run["results"] = results
	}
}

// sortByID sorts an array of objects by their "id" field
func sortByID(arr []interface{}) {
	sort.Slice(arr, func(i, j int) bool {
		iMap, iOk := arr[i].(map[string]interface{})
		jMap, jOk := arr[j].(map[string]interface{})
		if !iOk || !jOk {
			return false
		}
		iID, _ := iMap["id"].(string) //nolint:errcheck // test helper, ok to ignore
		jID, _ := jMap["id"].(string) //nolint:errcheck // test helper, ok to ignore
		return iID < jID
	})
}

// sortByRuleID sorts results for stable comparison. Tiebreakers (in order):
//  1. ruleId — primary key
//  2. artifact URI — needed when multiple findings share the same rule but differ in file
//  3. fingerprint identity — needed when findings share both rule and file (e.g. same secret
//     rule detected at different locations in the same file)
func sortByRuleID(arr []interface{}) {
	sort.Slice(arr, func(i, j int) bool {
		iMap, iOk := arr[i].(map[string]interface{})
		jMap, jOk := arr[j].(map[string]interface{})
		if !iOk || !jOk {
			return false
		}
		iID, _ := iMap["ruleId"].(string) //nolint:errcheck // test helper, ok to ignore
		jID, _ := jMap["ruleId"].(string) //nolint:errcheck // test helper, ok to ignore
		if iID != jID {
			return iID < jID
		}
		iURI := extractArtifactURI(iMap)
		jURI := extractArtifactURI(jMap)
		if iURI != jURI {
			return iURI < jURI
		}
		return extractFingerprint(iMap) < extractFingerprint(jMap)
	})
}

func extractFingerprint(result map[string]interface{}) string {
	fps, ok := result["fingerprints"].(map[string]interface{})
	if !ok {
		return ""
	}
	if id, ok := fps["identity"].(string); ok {
		return id
	}
	return ""
}

func extractArtifactURI(result map[string]interface{}) string {
	locations, ok := result["locations"].([]interface{})
	if !ok || len(locations) == 0 {
		return ""
	}
	loc, ok := locations[0].(map[string]interface{})
	if !ok {
		return ""
	}
	physLoc, ok := loc["physicalLocation"].(map[string]interface{})
	if !ok {
		return ""
	}
	artLoc, ok := physLoc["artifactLocation"].(map[string]interface{})
	if !ok {
		return ""
	}
	uri, ok := artLoc["uri"].(string)
	if !ok {
		return ""
	}
	return uri
}

// normalizeHelpContent removes help.markdown content to avoid comparing test data descriptions
func normalizeHelpContent(run map[string]interface{}) {
	normalizeRuleHelp(run)
	normalizeResultURIs(run)
}

// normalizeRuleHelp removes help.markdown and normalizes tags in rules
func normalizeRuleHelp(run map[string]interface{}) {
	tool, ok := run["tool"].(map[string]interface{})
	if !ok {
		return
	}
	driver, ok := tool["driver"].(map[string]interface{})
	if !ok {
		return
	}
	rules, ok := driver["rules"].([]interface{})
	if !ok {
		return
	}
	for _, ruleInterface := range rules {
		rule, ok := ruleInterface.(map[string]interface{})
		if !ok {
			continue
		}
		// Remove help.markdown to avoid comparing vulnerability descriptions
		if help, ok := rule["help"].(map[string]interface{}); ok {
			// compare markdown up to 5000 bytes
			if markdown, ok := help["markdown"].(string); ok {
				markdown = strings.Replace(markdown, "gomodules", "golang", -1)
				if len(markdown) > 5000 {
					help["markdown"] = markdown[:5000]
				} else {
					help["markdown"] = markdown
				}
			}
		}

		// Normalize tags order & name
		if props, ok := rule["properties"].(map[string]interface{}); ok {
			if tags, ok := props["tags"].([]interface{}); ok {
				// Rename "gomodules" to "golang" for consistency
				for i, tag := range tags {
					if tag == "gomodules" {
						tags[i] = "golang"
					}
				}
				sortTags(tags)
			}
		}
	}
}

// normalizeResultURIs normalizes file URIs to generic "manifest" name
func normalizeResultURIs(run map[string]interface{}) {
	results, ok := run["results"].([]interface{})
	if !ok {
		return
	}
	for _, resultInterface := range results {
		result, ok := resultInterface.(map[string]interface{})
		if !ok {
			continue
		}
		normalizeFixURIs(result)
	}
}

// normalizeFixURIs normalizes URIs in fixes
func normalizeFixURIs(result map[string]interface{}) {
	fixes, ok := result["fixes"].([]interface{})
	if !ok {
		return
	}
	for _, fixInterface := range fixes {
		fix, ok := fixInterface.(map[string]interface{})
		if !ok {
			continue
		}
		artChanges, ok := fix["artifactChanges"].([]interface{})
		if !ok {
			continue
		}
		for _, changeInterface := range artChanges {
			change, ok := changeInterface.(map[string]interface{})
			if !ok {
				continue
			}
			artLoc, ok := change["artifactLocation"].(map[string]interface{})
			if !ok {
				continue
			}
			uri, ok := artLoc["uri"].(string)
			if !ok {
				continue
			}
			if strings.HasSuffix(uri, "package.json") || strings.HasSuffix(uri, "package-lock.json") || strings.HasSuffix(uri, "pom.xml") {
				if idx := strings.LastIndex(uri, "/"); idx >= 0 {
					artLoc["uri"] = uri[:idx+1] + "manifest"
				} else {
					artLoc["uri"] = "manifest"
				}
				artLoc["uri"] = "manifest"
			}
		}
	}
}

// normalizeSuppressions removes suppressions from results for consistent comparison
//
//nolint:gocyclo // to avoid repetition it's easier to read this way
func normalizeSuppressions(run map[string]interface{}, ignoreSuppressions bool) {
	results, ok := run["results"].([]interface{})
	if !ok {
		return
	}

	// just generally remove all suppressions available
	if ignoreSuppressions {
		for _, resultInterface := range results {
			result, ok := resultInterface.(map[string]interface{})
			if !ok {
				continue
			}
			delete(result, "suppressions")
		}
		return
	}

	// otherwise use suppression information to remove rules and results to be comparable with the legacy output
	var driver map[string]interface{}
	var newRules []interface{}
	var rules []interface{}
	if tool, ok := run["tool"].(map[string]interface{}); ok {
		if driver, ok = tool["driver"].(map[string]interface{}); ok {
			if tmp, ok := driver["rules"].([]interface{}); ok {
				rules = tmp
			}
		}
	}

	// create a new results slice
	newResults := make([]interface{}, 0)
	suppressedResults := []string{}

	for _, resultInterface := range results {
		result, ok := resultInterface.(map[string]interface{})
		if !ok {
			continue
		}

		if result["suppressions"] != nil {
			ruleId, ok := result["ruleId"].(string)
			if !ok {
				continue
			}
			suppressedResults = append(suppressedResults, ruleId)
			continue
		}

		newResults = append(newResults, resultInterface)
	}

	for _, rule := range rules {
		if ruleAsMap, ok := rule.(map[string]interface{}); ok {
			ruleId, ok := ruleAsMap["id"].(string)
			if !ok {
				continue
			}
			if slices.Contains(suppressedResults, ruleId) {
				continue
			}

			newRules = append(newRules, rule)
		}
	}

	run["results"] = newResults
	driver["rules"] = newRules
}

// normalizeFixes keeps only fixes that are present in expected SARIF.
// This handles cases where the actual output has additional fixes that weren't in the expected output.
func normalizeFixes(t *testing.T, expectedSarif, actualSarif map[string]interface{}) {
	t.Helper()

	expectedRuns, okExp := expectedSarif["runs"].([]interface{})
	actualRuns, okAct := actualSarif["runs"].([]interface{})
	if !okExp || !okAct {
		return
	}

	// Build a map of expected fixes by ruleId for quick lookup
	expectedFixesByRuleID := buildExpectedFixesMap(expectedRuns)

	// Process actual runs and filter fixes
	filterActualFixesByExpected(t, actualRuns, expectedFixesByRuleID)
}

// buildExpectedFixesMap builds a map of expected fixes by ruleId for quick lookup.
func buildExpectedFixesMap(expectedRuns []interface{}) map[string][]interface{} {
	expectedFixesByRuleID := make(map[string][]interface{})
	for _, runInterface := range expectedRuns {
		run, ok := runInterface.(map[string]interface{})
		if !ok {
			continue
		}
		results, ok := run["results"].([]interface{})
		if !ok {
			continue
		}
		for _, resultInterface := range results {
			result, ok := resultInterface.(map[string]interface{})
			if !ok {
				continue
			}
			ruleID, ok := result["ruleId"].(string)
			if !ok {
				continue
			}
			fixes, ok := result["fixes"].([]interface{})
			if ok && len(fixes) > 0 {
				expectedFixesByRuleID[ruleID] = fixes
			}
		}
	}
	return expectedFixesByRuleID
}

// filterActualFixesByExpected filters actual runs' fixes to only include those present in expected.
func filterActualFixesByExpected(t *testing.T, actualRuns []interface{}, expectedFixesByRuleID map[string][]interface{}) {
	t.Helper()

	for _, runInterface := range actualRuns {
		run, ok := runInterface.(map[string]interface{})
		if !ok {
			continue
		}
		results, ok := run["results"].([]interface{})
		if !ok {
			continue
		}
		processResultFixes(t, results, expectedFixesByRuleID)
	}
}

// processResultFixes processes each result's fixes and filters them based on expected fixes.
func processResultFixes(t *testing.T, results []interface{}, expectedFixesByRuleID map[string][]interface{}) {
	t.Helper()

	for _, resultInterface := range results {
		result, ok := resultInterface.(map[string]interface{})
		if !ok {
			continue
		}
		ruleID, ok := result["ruleId"].(string)
		if !ok {
			continue
		}
		actualFixes, ok := result["fixes"].([]interface{})
		if !ok || len(actualFixes) == 0 {
			continue
		}

		expectedFixes, hasExpectedFixes := expectedFixesByRuleID[ruleID]
		if !hasExpectedFixes {
			// No expected fixes for this rule, remove all fixes from actual
			delete(result, "fixes")
			continue
		}

		// Filter actual fixes to only include those present in expected
		filteredFixes := filterFixesByExpected(t, actualFixes, expectedFixes)
		if len(filteredFixes) == 0 {
			delete(result, "fixes")
		} else {
			result["fixes"] = filteredFixes
		}
	}
}

// filterFixesByExpected filters actual fixes to only include those present in expected fixes.
// Fixes are compared by marshaling to JSON for simple equality check.
func filterFixesByExpected(t *testing.T, actualFixes, expectedFixes []interface{}) []interface{} {
	t.Helper()

	// Create a set of expected fix JSON strings for comparison
	expectedFixSet := make(map[string]bool)
	for _, expectedFix := range expectedFixes {
		fixJSON, err := json.Marshal(expectedFix)
		if err != nil {
			t.Logf("Failed to marshal expected fix: %v", err)
			continue
		}
		expectedFixSet[string(fixJSON)] = true
	}

	// Filter actual fixes to only include those in expected set
	filteredFixes := make([]interface{}, 0)
	for _, actualFix := range actualFixes {
		fixJSON, err := json.Marshal(actualFix)
		if err != nil {
			t.Logf("Failed to marshal actual fix: %v", err)
			continue
		}
		if expectedFixSet[string(fixJSON)] {
			filteredFixes = append(filteredFixes, actualFix)
		}
	}

	return filteredFixes
}

// sortTags sorts tags alphabetically for consistent comparison
func sortTags(tags []interface{}) {
	sort.Slice(tags, func(i, j int) bool {
		iStr, iOk := tags[i].(string)
		jStr, jOk := tags[j].(string)
		if !iOk || !jOk {
			return false
		}
		return iStr < jStr
	})
}

// normalizeSarifForComparison removes or normalizes fields with known gaps
// to allow testing of correctly implemented features while documenting TODOs
func normalizeSarifForComparison(t *testing.T, sarifJSON string, ignoreSuppressions bool) map[string]interface{} {
	t.Helper()

	var sarif map[string]interface{}
	err := json.Unmarshal([]byte(sarifJSON), &sarif)
	assert.NoError(t, err)

	runs, ok := sarif["runs"].([]interface{})
	if !ok {
		return sarif
	}

	for _, runInterface := range runs {
		run, ok := runInterface.(map[string]interface{})
		if !ok {
			continue
		}

		// Normalize suppressions (not included in original SARIF)
		normalizeSuppressions(run, ignoreSuppressions)

		// Normalize automation ID (missing project name in actual output)
		normalizeAutomationID(run)

		// Normalize tool properties and rules (CVSS formatting, license wording)
		normalizeToolProperties(run)

		// Normalize result messages (license issue wording)
		normalizeResults(run)

		// Normalize help content (test data may have different vulnerability descriptions)
		normalizeHelpContent(run)
	}

	return sarif
}

func Test_UfmPresenter_Sarif(t *testing.T) {
	ri := runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("1.1301.0"))

	testCases := []struct {
		name               string
		expectedSarifPath  string
		testResultPath     string
		ignoreSuppressions bool
	}{
		{
			name:               "cli",
			expectedSarifPath:  "testdata/ufm/original_cli.sarif",
			testResultPath:     "testdata/ufm/testresult_cli.json",
			ignoreSuppressions: true,
		},
		{
			name:               "webgoat",
			expectedSarifPath:  "testdata/ufm/webgoat.sarif.json",
			testResultPath:     "testdata/ufm/webgoat.testresult.json",
			ignoreSuppressions: true,
		},
		{
			name:               "webgoat_with_suppression",
			expectedSarifPath:  "testdata/ufm/webgoat.ignore.sarif.json",
			testResultPath:     "testdata/ufm/webgoat.ignore.testresult.json",
			ignoreSuppressions: false,
		},
		{
			name:               "multiproject",
			expectedSarifPath:  "testdata/ufm/multi_project.sarif.json",
			testResultPath:     "testdata/ufm/multi_project.testresult.json",
			ignoreSuppressions: true,
		},
		{
			name:               "secrets",
			expectedSarifPath:  "testdata/ufm/secrets.sarif.json",
			testResultPath:     "testdata/ufm/secrets.testresult.json",
			ignoreSuppressions: true,
		},
		{
			name:               "secrets",
			expectedSarifPath:  "testdata/ufm/secrets.0findings.sarif.json",
			testResultPath:     "testdata/ufm/secrets.0findings.testresult.json",
			ignoreSuppressions: true,
		},
		{
			name:               "secrets_duplicated_rules_and_multiple_findings",
			expectedSarifPath:  "testdata/ufm/secrets.duplicated-sarif-rules.sarif.json",
			testResultPath:     "testdata/ufm/secrets.duplicated-sarif-rules.testresult.json",
			ignoreSuppressions: true,
		},
		{
			name:               "secrets_with_report",
			expectedSarifPath:  "testdata/ufm/secrets.with-report.sarif.json",
			testResultPath:     "testdata/ufm/secrets.with-report.testresult.json",
			ignoreSuppressions: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.FileExists(t, tc.testResultPath, "fixture missing — regenerate via `make generate-fixture` (see CONTRIBUTING.md)")

			expectedSarifBytes, err := os.ReadFile(tc.expectedSarifPath)
			if os.IsNotExist(err) && regenerateExpectedFiles {
				expectedSarifBytes = nil
			} else {
				assert.NoError(t, err)
			}

			testResultBytes, err := os.ReadFile(tc.testResultPath)
			assert.NoError(t, err)

			testResult, err := ufm.NewSerializableTestResultFromBytes(testResultBytes)
			assert.NoError(t, err)

			config := configuration.NewWithOpts()

			writer := &bytes.Buffer{}

			presenter := presenters.NewUfmRenderer(testResult, config, writer, presenters.UfmWithRuntimeInfo(ri))
			err = presenter.RenderTemplate(presenters.ApplicationSarifTemplatesUfm, presenters.ApplicationSarifMimeType)
			assert.NoError(t, err)

			validateSarifData(t, writer.Bytes())

			if regenerateExpectedFiles {
				if writeErr := os.WriteFile(tc.expectedSarifPath, writer.Bytes(), 0o644); writeErr != nil {
					t.Fatalf("failed to regenerate %s: %v", tc.expectedSarifPath, writeErr)
				}
				t.Skipf("regenerated %s", tc.expectedSarifPath)
			}

			// Normalize both expected and actual SARIF to ignore known gaps while testing implemented features
			expectedNormalized := normalizeSarifForComparison(t, string(expectedSarifBytes), tc.ignoreSuppressions)
			actualNormalized := normalizeSarifForComparison(t, writer.String(), tc.ignoreSuppressions)

			// Normalize fixes to only keep fixes that are present in expected SARIF
			normalizeFixes(t, expectedNormalized, actualNormalized)

			// Convert back to JSON for comparison
			expectedJSON, err := json.MarshalIndent(expectedNormalized, "", "  ")
			assert.NoError(t, err)
			actualJSON, err := json.MarshalIndent(actualNormalized, "", "  ")
			assert.NoError(t, err)

			// Write to temp files for debugging if test fails
			if !assert.JSONEq(t, string(expectedJSON), string(actualJSON),
				"SARIF output differs. Known gaps are normalized:\n"+
					"- Automation ID: missing project name\n"+
					"- Suppressions: not included in original SARIF\n"+
					"- Fix packages: using vulnerable package instead of direct dependency\n"+
					"- Package versions: may differ based on dependency path selection\n"+
					"- Dependency path ordering: paths are sorted but may differ from original") {
				// Write files for debugging (best effort, ignore errors)
				if err := os.WriteFile(fmt.Sprintf("/tmp/%s_expected_normalized.json", tc.name), expectedJSON, 0644); err != nil {
					t.Logf("Failed to write expected output: %v", err)
				}
				if err := os.WriteFile(fmt.Sprintf("/tmp/%s_actual_normalized.json", tc.name), actualJSON, 0644); err != nil {
					t.Logf("Failed to write actual output: %v", err)
				}
				t.Logf("Wrote normalized outputs to /tmp/%s_expected_normalized.json and /tmp/%s_actual_normalized.json for debugging", tc.name, tc.name)
			}
		})
	}
}

// BenchmarkUfmPresenter_Sarif_MemoryUsage benchmarks SARIF rendering with large test API responses
// to measure memory usage and performance when processing many issues.
func BenchmarkUfmPresenter_Sarif_MemoryUsage(b *testing.B) {
	ri := runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("1.1301.0"))

	benchmarkCases := []struct {
		name           string
		findingsCount  int
		issuesExpected int
	}{
		{
			name:           "10_000_findings",
			findingsCount:  10000,
			issuesExpected: 5000,
		},
		{
			name:           "1_000_000_findings",
			findingsCount:  1000000,
			issuesExpected: 500000,
		},
	}

	poolForHeapAndSys := func(done chan struct{}, maxHeapMB *uint64, maxSysMB *uint64, pollInterval time.Duration) {
		ticker := time.NewTicker(pollInterval)
		defer ticker.Stop()

		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				var m runtime.MemStats
				runtime.ReadMemStats(&m)

				heapMB := m.HeapInuse / 1024 / 1024
				sysMB := m.Sys / 1024 / 1024

				if heapMB > *maxHeapMB {
					*maxHeapMB = heapMB
				}
				if sysMB > *maxSysMB {
					*maxSysMB = sysMB
				}
			}
		}
	}

	for _, bc := range benchmarkCases {
		testResult := generateLargeTestResult(b, bc.findingsCount, bc.issuesExpected)
		testResults := []testapi.TestResult{testResult}

		b.Logf("Generated %d findings grouped into %d issues", bc.findingsCount, bc.issuesExpected)
		b.ResetTimer()

		var maxHeapMB, maxSysMB uint64
		done := make(chan struct{})
		pollInterval := time.Millisecond * 100
		if bc.findingsCount >= 1_000_000 {
			pollInterval = time.Second
		}

		go poolForHeapAndSys(done, &maxHeapMB, &maxSysMB, pollInterval)

		runtime.GC()
		start := time.Now()

		config := configuration.NewWithOpts()
		writer := &bytes.Buffer{}

		presenter := presenters.NewUfmRenderer(testResults, config, writer, presenters.UfmWithRuntimeInfo(ri))
		err := presenter.RenderTemplate(presenters.ApplicationSarifTemplatesUfm, presenters.ApplicationSarifMimeType)

		duration := time.Since(start)
		close(done)

		if err != nil {
			b.Fatalf("Failed to render SARIF: %v", err)
		}

		outputSizeMB := float64(writer.Len()) / 1024 / 1024

		if writer.Len() == 0 {
			b.Fatalf("SARIF output is empty!")
		}

		b.Logf("Duration: %v | Peak heap: %d MB, Peak sys: %d MB | Output: %.2f MB",
			duration, maxHeapMB, maxSysMB, outputSizeMB)
	}
}

// generateLargeTestResult creates a test result with the specified number of findings
// for benchmarking memory usage and performance.
// issuesExpected determines how many unique issues to create by grouping findings.
func generateLargeTestResult(tb testing.TB, findingsCount, issuesExpected int) testapi.TestResult {
	tb.Helper()

	// Calculate grouping factor based on expected issues
	groupingFactor := findingsCount / issuesExpected
	if groupingFactor < 1 {
		groupingFactor = 1
	}

	testID := uuid.New()
	createdAt := time.Now().UTC().Truncate(time.Second)
	passFail := testapi.Fail
	outcomeReason := testapi.TestOutcomeReasonPolicyBreach

	// Create test configuration
	failOnUpgradable := false
	severityThreshold := testapi.SeverityLow
	testConfig := &testapi.TestConfiguration{
		LocalPolicy: &testapi.LocalPolicy{
			FailOnUpgradable:       &failOnUpgradable,
			SeverityThreshold:      &severityThreshold,
			SuppressPendingIgnores: false,
		},
		Timeout: &testapi.TimeoutSpec{
			Outcome: testapi.Fail,
			Seconds: 1200,
		},
	}

	var testSubject testapi.TestSubject
	err := testSubject.FromDepGraphSubject(testapi.DepGraphSubject{
		Locator: testapi.LocalPathLocator{
			Paths: []string{"package-lock.json"},
			Type:  testapi.LocalPath,
		},
		Type: testapi.DepGraphSubjectTypeDepGraph,
	})
	if err != nil {
		tb.Fatalf("Failed to create test subject: %v", err)
	}

	findings := make([]testapi.FindingData, 0, findingsCount)

	// Define realistic vulnerability templates based on actual Snyk data
	vulnTemplates := []struct {
		id          string
		title       string
		description string
		severity    testapi.Severity
		cvssScore   float64
		packageName string
		cveID       string
		cweID       string
	}{
		{
			id:          "SNYK-JS-GOT-2932019",
			title:       "Open Redirect",
			description: "## Overview\n\nAffected versions of this package are vulnerable to Open Redirect due to missing verification of requested URLs. It allowed a victim to be redirected to a UNIX socket.\n## Remediation\nUpgrade `got` to version 11.8.5, 12.1.0 or higher.\n## References\n- [GitHub Diff](https://github.com/sindresorhus/got/compare/v12.0.3...v12.1.0)\n- [GitHub PR](https://github.com/sindresorhus/got/pull/2047)\n\n## Details\n\nOpen redirect vulnerabilities occur when a web application accepts a user-controlled input that specifies a link to an external site, and uses that link in a Redirect. This simplifies phishing attacks.\n\nAn attacker can construct a URL within the application that causes a redirection to an arbitrary external domain. This behavior can be leveraged to facilitate phishing attacks against users of the application. The ability to use an authentic application URL, targeting the correct domain and with a valid SSL certificate (if SSL is used), lends credibility to the phishing attack because many users, even those who are security conscious, may not notice the subsequent redirection to a different domain.",
			severity:    testapi.SeverityMedium,
			cvssScore:   5.4,
			packageName: "got",
			cveID:       "CVE-2022-33987",
			cweID:       "CWE-601",
		},
		{
			id:          "SNYK-JS-DEBUG-14214893",
			title:       "Alternate solution to CWE-1333 | Inefficient Regular Expression Complexity",
			description: "## Overview\n[debug](https://github.com/visionmedia/debug) is a small debugging utility.\n\nAffected versions of this package are vulnerable to Alternate solution to CWE-1333 | Inefficient Regular Expression Complexity. None\n## Remediation\nThere is no fixed version for `debug`.\n\n## References\n- [GitHub Issue](https://github.com/debug-js/debug/issues/957)\n\n## Details\n\nDenial of Service (DoS) describes a family of attacks, all aimed at making a system inaccessible to its original and legitimate users. There are many types of DoS attacks, ranging from trying to clog the network pipes to the system by generating a large volume of traffic from many machines (a Distributed Denial of Service - DDoS - attack) to sending crafted requests that cause a system to crash or take a disproportional amount of time to process.\n\nThe Regular expression Denial of Service (ReDoS) is a type of Denial of Service attack. Regular expressions are incredibly powerful, but they aren't very intuitive and can ultimately end up making it easy for attackers to take your site down.",
			severity:    testapi.SeverityMedium,
			cvssScore:   6.9,
			packageName: "debug",
			cveID:       "CVE-9999-1234",
			cweID:       "CWE-109",
		},
		{
			id:          "SNYK-JS-BRACEEXPANSION-9789073",
			title:       "Regular Expression Denial of Service (ReDoS)",
			description: "## Overview\n[brace-expansion](https://github.com/juliangruber/brace-expansion) is a Brace expansion as known from sh/bash\n\nAffected versions of this package are vulnerable to Regular Expression Denial of Service (ReDoS) in the `expand()` function, which is prone to catastrophic backtracking on very long malicious inputs.\n## PoC\n```js\nimport index from \"./index.js\";\n\nlet str = \"{a}\" + \",\".repeat(100000) + \"\\u0000\";\n\nlet startTime = performance.now();\n\nconst result = index(str);\n\nlet endTime = performance.now();\n\nlet timeTaken = endTime - startTime;\n\nconsole.log(`匹配耗时: ${timeTaken.toFixed(3)} 毫秒`);\n```\n\n## Details\n\nDenial of Service (DoS) describes a family of attacks, all aimed at making a system inaccessible to its original and legitimate users. There are many types of DoS attacks, ranging from trying to clog the network pipes to the system by generating a large volume of traffic from many machines (a Distributed Denial of Service - DDoS - attack) to sending crafted requests that cause a system to crash or take a disproportional amount of time to process.\n\nThe Regular expression Denial of Service (ReDoS) is a type of Denial of Service attack. Regular expressions are incredibly powerful, but they aren't very intuitive and can ultimately end up making it easy for attackers to take your site down.\n\nLet's take the following regular expression as an example:\n```js\nregex = /A(B|C+)+D/\n```\n\nThis regular expression accomplishes the following:\n- `A` The string must start with the letter 'A'\n- `(B|C+)+` The string must then follow the letter A with either the letter 'B' or some number of occurrences of the letter 'C' (the `+` matches one or more times). The `+` at the end of this section states that we can look for one or more matches of this section.\n- `D` Finally, we ensure this section of the string ends with a 'D'\n\nThe expression would match inputs such as `ABBD`, `ABCCCCD`, `ABCBCCCD` and `ACCCCCD`\n\n## Remediation\nUpgrade `brace-expansion` to version 1.1.12, 2.0.2, 3.0.1, 4.0.1 or higher.",
			severity:    testapi.SeverityLow,
			cvssScore:   2.3,
			packageName: "brace-expansion",
			cveID:       "CVE-2025-5889",
			cweID:       "CWE-1333",
		},
		{
			id:          "SNYK-JS-MARKED-2342082",
			title:       "Regular Expression Denial of Service (ReDoS)",
			description: "## Overview\n[marked](https://marked.js.org/) is a low-level compiler for parsing markdown without caching or blocking for long periods of time.\n\nAffected versions of this package are vulnerable to Regular Expression Denial of Service (ReDoS) when unsanitized user input is passed to `block.def`.\n\n## PoC\n```js\nimport * as marked from \"marked\";\nmarked.parse(`[x]:${' '.repeat(1500)}x ${' '.repeat(1500)} x`);\n```\n\n## Details\n\nDenial of Service (DoS) describes a family of attacks, all aimed at making a system inaccessible to its original and legitimate users. There are many types of DoS attacks, ranging from trying to clog the network pipes to the system by generating a large volume of traffic from many machines (a Distributed Denial of Service - DDoS - attack) to sending crafted requests that cause a system to crash or take a disproportional amount of time to process.\n\nThe Regular expression Denial of Service (ReDoS) is a type of Denial of Service attack. Regular expressions are incredibly powerful, but they aren't very intuitive and can ultimately end up making it easy for attackers to take your site down.\n\nLet's take the following regular expression as an example:\n```js\nregex = /A(B|C+)+D/\n```\n\nThis regular expression accomplishes the following:\n- `A` The string must start with the letter 'A'\n- `(B|C+)+` The string must then follow the letter A with either the letter 'B' or some number of occurrences of the letter 'C' (the `+` matches one or more times). The `+` at the end of this section states that we can look for one or more matches of this section.\n- `D` Finally, we ensure this section of the string ends with a 'D'\n\nThe expression would match inputs such as `ABBD`, `ABCCCCD`, `ABCBCCCD` and `ACCCCCD`\n\nIt most cases, it doesn't take very long for a regex engine to find a match:\n\n```bash\n$ time node -e '/A(B|C+)+D/.test(\"ACCCCCCCCCCCCCCCCCCCCCCCCCCCCD\")'\n0.04s user 0.01s system 95% cpu 0.052 total\n\n$ time node -e '/A(B|C+)+D/.test(\"ACCCCCCCCCCCCCCCCCCCCCCCCCCCCX\")'\n1.79s user 0.02s system 99% cpu 1.812 total\n```\n\nThe entire process of testing it against a 30 characters long string takes around ~52ms. But when given an invalid string, it takes nearly two seconds to complete the test, over ten times as long as it took to test a valid string. The dramatic difference is due to the way regular expressions get evaluated.\n\n## Remediation\nUpgrade `marked` to version 4.0.10 or higher.",
			severity:    testapi.SeverityMedium,
			cvssScore:   5.3,
			packageName: "marked",
			cveID:       "CVE-2022-21680",
			cweID:       "CWE-1333",
		},
		{
			id:          "SNYK-JS-ASYNC-12239908",
			title:       "Directory Traversal",
			description: "## Overview\n\nAffected versions of this package are vulnerable to Directory Traversal. Async <= 2.6.4 and <= 3.2.5 are vulnerable to ReDoS (Regular Expression Denial of Service) while parsing function in autoinject function.\n\n## Details\n\nA Directory Traversal attack (also known as path traversal) aims to access files and directories that are stored outside the intended folder. By manipulating files with \"dot-dot-slash (../)\" sequences and its variations, or by using absolute file paths, it may be possible to access arbitrary files and directories stored on file system, including application source code, configuration, and other critical system files.\n\nDirectory Traversal vulnerabilities can be generally divided into two types:\n\n- **Information Disclosure**: Allows the attacker to gain information about the folder structure or read the contents of sensitive files on the system.\n\n`st` is a module for serving static files on web pages, and contains a [vulnerability of this type](https://snyk.io/vuln/npm:st:20140206). In our example, we will serve files from the `public` route.\n\nIf an attacker requests the following URL from our server, it will in turn leak the sensitive private key of the root user.\n\n```\ncurl http://localhost:8080/public/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/root/.ssh/id_rsa\n```\n**Note** `%2e` is the URL encoded version of `.` (dot).\n\n- **Writing arbitrary files**: Allows the attacker to create or replace existing files. This type of vulnerability is also known as `Zip-Slip`. \n\nOne way to achieve this is by using a malicious `zip` archive that holds path traversal filenames. When each filename in the zip archive gets concatenated to the target extraction folder, without validation, the final path ends up outside of the target folder. If an executable or a configuration file is overwritten with a file containing malicious code, the problem can turn into an arbitrary code execution issue quite easily.\n\n## Remediation\nUpgrade `async` to version  or higher.\n## References\n- [Vulnerable Code](https://github.com/caolan/async/blob/v3.2.5/lib/autoInject.js#L41)\n- [Vulnerable Code](https://github.com/caolan/async/blob/v3.2.5/lib/autoInject.js#L6)",
			severity:    testapi.SeverityHigh,
			cvssScore:   7.5,
			packageName: "async",
			cveID:       "CVE-2024-39249",
			cweID:       "CWE-22",
		},
		{
			id:          "SNYK-JS-COOKIE-13271683",
			title:       "Arbitrary Code Injection",
			description: "## Overview\n\nAffected versions of this package are vulnerable to Arbitrary Code Injection cookie is a basic HTTP cookie parser and serializer for HTTP servers. The cookie name could be used to set other fields of the cookie, resulting in an unexpected cookie value. A similar escape can be used for path and domain, which could be abused to alter other fields of the cookie. Upgrade to 0.7.0, which updates the validation for name, path, and domain.\n## Remediation\nUpgrade `cookie` to version 1.0.0 or higher.\n## References\n- [GitHub Advisory](https://github.com/jshttp/cookie/security/advisories/GHSA-pxg6-pf52-xh8x)\n- [GitHub Commit](https://github.com/jshttp/cookie/commit/e10042845354fea83bd8f34af72475eed1dadf5c)\n- [GitHub PR](https://github.com/jshttp/cookie/pull/167)\n\n## Details\n\nCode Injection vulnerabilities allow an attacker to execute arbitrary code in the context of the vulnerable application. This type of vulnerability occurs when user input is not properly validated or sanitized before being executed as code.\n\nIn the case of cookie parsing, improper validation of cookie names, paths, or domains can lead to injection attacks where malicious code is executed when the cookie is processed. This can result in unauthorized access, data theft, or complete system compromise.\n\nThe vulnerability in the cookie package allows attackers to manipulate cookie fields by injecting special characters or escape sequences in the cookie name, potentially leading to unexpected behavior or security bypasses.",
			severity:    testapi.SeverityMedium,
			cvssScore:   6.9,
			packageName: "cookie",
			cveID:       "CVE-2024-47764",
			cweID:       "CWE-74",
		},
		{
			id:          "SNYK-JS-LODASH-12239302",
			title:       "Denial of Service (DoS)",
			description: "## Overview\n[lodash](https://www.npmjs.com/package/lodash) is a modern JavaScript utility library delivering modularity, performance, & extras.\n\nAffected versions of this package are vulnerable to Denial of Service (DoS). An issue was discovered in Juju that resulted in the leak of the sensitive context ID, which allows a local unprivileged attacker to access other sensitive data or relation accessible to the local charm.\n\n## Details\n\nDenial of Service (DoS) describes a family of attacks, all aimed at making a system inaccessible to its intended and legitimate users.\n\nUnlike other vulnerabilities, DoS attacks usually do not aim at breaching security. Rather, they are focused on making websites and services unavailable to genuine users resulting in downtime.\n\nOne popular Denial of Service vulnerability is DDoS (a Distributed Denial of Service), an attack that attempts to clog network pipes to the system by generating a large volume of traffic from many machines.\n\nWhen it comes to open source libraries, DoS vulnerabilities allow attackers to trigger such a crash or crippling of the service by using a flaw either in the application code or from the use of open source libraries.\n\nTwo common types of DoS vulnerabilities:\n\n* High CPU/Memory Consumption- An attacker sending crafted requests that could cause the system to take a disproportionate amount of time to process. For example, [commons-fileupload:commons-fileupload](SNYK-JAVA-COMMONSFILEUPLOAD-30082).\n\n* Crash - An attacker sending crafted requests that could cause the system to crash. For Example,  [npm `ws` package](https://snyk.io/vuln/npm:ws:20171108)\n\n## Remediation\nUpgrade `lodash` to version  or higher.\n## References\n- [AAAA](https://www.cve.org/CVERecord?id=CVE-2024-6984)\n- [GitHub Advisory](https://github.com/juju/juju/security/advisories/GHSA-6vjm-54vp-mxhx)\n- [GitHub Commit](https://github.com/juju/juju/commit/da929676853092a29ddf8d589468cf85ba3efaf2)",
			severity:    testapi.SeverityHigh,
			cvssScore:   7.5,
			packageName: "lodash",
			cveID:       "CVE-2024-6984",
			cweID:       "CWE-400",
		},
		{
			id:          "snyk:lic:npm:shescape:MPL-2.0",
			title:       "MPL-2.0 License Issue",
			description: "## Overview\n\nThis package contains a dependency with a Mozilla Public License 2.0 (MPL-2.0) license. The MPL-2.0 is a copyleft license that is more permissive than the GPL but requires that modifications to MPL-licensed code be made available under the MPL.\n\n## License Details\n\nThe Mozilla Public License 2.0 (MPL-2.0) is a weak copyleft license that allows you to combine MPL-licensed code with code under other licenses (including proprietary licenses) in a larger work, but requires that any modifications to the MPL-licensed code itself be made available under the MPL.\n\nKey requirements of MPL-2.0:\n- Source code of MPL-licensed files must remain available under MPL-2.0\n- Modifications to MPL-licensed files must be made available under MPL-2.0\n- You must include the MPL-2.0 license text and copyright notices\n- Patent grants are included for contributors\n\n## Remediation\n\nReview your organization's license policy to determine if MPL-2.0 licensed dependencies are acceptable for your use case. If not, consider finding an alternative package with a more permissive license.\n\n## References\n- [Mozilla Public License 2.0 Full Text](https://www.mozilla.org/en-US/MPL/2.0/)\n- [MPL-2.0 FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/)",
			severity:    testapi.SeverityLow,
			cvssScore:   0.0,
			packageName: "shescape",
			cveID:       "",
			cweID:       "",
		},
	}

	// Generate findings using templates with variations
	for i := 0; i < findingsCount; i++ {
		// Group findings based on groupingFactor
		// groupingFactor=2: findings 0,1 share key; 2,3 share key; etc.
		// groupingFactor=3: findings 0,1,2 share key; 3,4,5 share key; etc.
		groupID := i / groupingFactor

		// Use the groupID to select base template, but make the vulnerability ID unique per group
		// This ensures we get the expected number of issues in the SARIF output
		baseTemplate := vulnTemplates[groupID%len(vulnTemplates)]

		// Create a template with unique ID for this group
		template := baseTemplate
		template.id = fmt.Sprintf("%s-group-%d", baseTemplate.id, groupID)
		findingKey := template.id

		// Create problems with the unique vulnerability ID
		problems := createProblems(tb, template, i)

		// Create package location
		packageVersion := fmt.Sprintf("1.%d.0", i%10)
		packageLocation := createPackageLocation(tb, template.packageName, packageVersion)

		// Create dependency path evidence
		depPathEvidence := createDependencyPathEvidence(tb, template.packageName, packageVersion, i)

		// Create finding attributes
		findingAttrs := testapi.FindingAttributes{
			CauseOfFailure: i%10 == 0,
			Description:    fmt.Sprintf("%s (instance %d)", template.description, i),
			Evidence:       []testapi.Evidence{depPathEvidence},
			FindingType:    testapi.FindingTypeSca,
			Key:            findingKey,
			Locations:      []testapi.FindingLocation{packageLocation},
			Problems:       problems,
			Rating:         testapi.Rating{Severity: template.severity},
			Risk:           testapi.Risk{RiskScore: &testapi.RiskScore{Value: uint16(template.cvssScore * 10)}},
			Title:          fmt.Sprintf("%s in %s", template.title, template.packageName),
		}

		// Create finding data
		findingID := uuid.New()
		findingDataType := testapi.Findings
		findingData := testapi.FindingData{
			Attributes: &findingAttrs,
			Id:         &findingID,
			Type:       &findingDataType,
		}

		findings = append(findings, findingData)
	}

	// Calculate summaries based on generated findings
	severityCounts := map[testapi.Severity]int{
		testapi.SeverityCritical: 0,
		testapi.SeverityHigh:     0,
		testapi.SeverityMedium:   0,
		testapi.SeverityLow:      0,
	}

	for _, finding := range findings {
		if finding.Attributes != nil {
			severityCounts[finding.Attributes.Rating.Severity]++
		}
	}

	countByMap := map[string]map[string]uint32{
		"result_type": {
			"sca":   uint32(findingsCount),
			"sast":  0,
			"dast":  0,
			"other": 0,
		},
		"severity": {
			"critical": uint32(severityCounts[testapi.SeverityCritical]),
			"high":     uint32(severityCounts[testapi.SeverityHigh]),
			"medium":   uint32(severityCounts[testapi.SeverityMedium]),
			"low":      uint32(severityCounts[testapi.SeverityLow]),
			"none":     0,
			"other":    0,
		},
	}

	effectiveSummary := &testapi.FindingSummary{
		Count:   uint32(findingsCount),
		CountBy: &countByMap,
	}

	// Create the test result using JSON marshaling/unmarshaling approach
	// This mimics how real test results are created from API responses
	testResultData := map[string]interface{}{
		"testId":            testID,
		"testConfiguration": testConfig,
		"createdAt":         createdAt,
		"testSubject":       testSubject,
		"executionState":    testapi.TestExecutionStatesFinished,
		"passFail":          passFail,
		"outcomeReason":     outcomeReason,
		"effectiveSummary":  effectiveSummary,
		"rawSummary":        effectiveSummary,
		"findings":          findings,
		"findingsComplete":  true,
	}

	// Marshal to JSON and then unmarshal to create a proper test result
	jsonBytes, err := json.Marshal([]interface{}{testResultData})
	if err != nil {
		tb.Fatalf("Failed to marshal test result: %v", err)
	}

	results, err := ufm.NewSerializableTestResultFromBytes(jsonBytes)
	if err != nil {
		tb.Fatalf("Failed to create test result from bytes: %v", err)
	}

	if len(results) == 0 {
		tb.Fatalf("No test results created")
	}

	return results[0]
}

// createProblems creates the problem list for a finding based on the template.
func createProblems(tb testing.TB, template struct {
	id          string
	title       string
	description string
	severity    testapi.Severity
	cvssScore   float64
	packageName string
	cveID       string
	cweID       string
}, findingIndex int) []testapi.Problem {
	tb.Helper()

	var problems []testapi.Problem

	// Add Snyk vulnerability or license problem
	if template.id != "" && !strings.Contains(template.id, "lic:") {
		var snykVulnProblem testapi.Problem
		var ecosystem testapi.SnykvulndbPackageEcosystem
		err := ecosystem.FromSnykvulndbBuildPackageEcosystem(testapi.SnykvulndbBuildPackageEcosystem{
			PackageManager: "npm",
		})
		if err != nil {
			tb.Fatalf("Failed to create ecosystem: %v", err)
		}

		isFixable := findingIndex%2 == 0
		var fixedVersions []string
		if isFixable {
			fixedVersions = []string{fmt.Sprintf("1.%d.1", findingIndex%10+1)}
		}

		err = snykVulnProblem.FromSnykVulnProblem(testapi.SnykVulnProblem{
			Id:                       template.id,
			Source:                   testapi.SnykVuln,
			Severity:                 template.severity,
			CvssBaseScore:            testapi.SnykvulndbCvssScore(template.cvssScore),
			PackageName:              template.packageName,
			PackageVersion:           fmt.Sprintf("1.%d.0", findingIndex%10),
			IsFixable:                isFixable,
			InitiallyFixedInVersions: fixedVersions,
			Ecosystem:                ecosystem,
		})
		if err != nil {
			tb.Fatalf("Failed to create Snyk vuln problem: %v", err)
		}
		problems = append(problems, snykVulnProblem)
	} else if strings.Contains(template.id, "lic:") {
		var licenseProblem testapi.Problem
		var ecosystem testapi.SnykvulndbPackageEcosystem
		err := ecosystem.FromSnykvulndbBuildPackageEcosystem(testapi.SnykvulndbBuildPackageEcosystem{
			PackageManager: "npm",
		})
		if err != nil {
			tb.Fatalf("Failed to create ecosystem: %v", err)
		}

		err = licenseProblem.FromSnykLicenseProblem(testapi.SnykLicenseProblem{
			Id:          template.id,
			Source:      testapi.SnykLicense,
			Severity:    template.severity,
			PackageName: template.packageName,
			Ecosystem:   ecosystem,
		})
		if err != nil {
			tb.Fatalf("Failed to create Snyk license problem: %v", err)
		}
		problems = append(problems, licenseProblem)
	}

	// Add CVE problem if available
	if template.cveID != "" {
		var cveProblem testapi.Problem
		err := cveProblem.FromCveProblem(testapi.CveProblem{
			Id:     template.cveID,
			Source: testapi.Cve,
		})
		if err != nil {
			tb.Fatalf("Failed to create CVE problem: %v", err)
		}
		problems = append(problems, cveProblem)
	}

	// Add CWE problem if available
	if template.cweID != "" {
		var cweProblem testapi.Problem
		err := cweProblem.FromCweProblem(testapi.CweProblem{
			Id:     template.cweID,
			Source: testapi.Cwe,
		})
		if err != nil {
			tb.Fatalf("Failed to create CWE problem: %v", err)
		}
		problems = append(problems, cweProblem)
	}

	return problems
}

// createPackageLocation creates a package location for a finding.
func createPackageLocation(tb testing.TB, packageName, packageVersion string) testapi.FindingLocation {
	tb.Helper()

	var packageLocation testapi.FindingLocation
	err := packageLocation.FromPackageLocation(testapi.PackageLocation{
		Package: testapi.Package{
			Name:    packageName,
			Version: packageVersion,
		},
		Type: testapi.PackageLocationTypePackage,
	})
	if err != nil {
		tb.Fatalf("Failed to create package location: %v", err)
	}
	return packageLocation
}

// createDependencyPathEvidence creates dependency path evidence for a finding.
func createDependencyPathEvidence(tb testing.TB, packageName, packageVersion string, findingIndex int) testapi.Evidence {
	tb.Helper()

	var depPathEvidence testapi.Evidence
	err := depPathEvidence.FromDependencyPathEvidence(testapi.DependencyPathEvidence{
		Path: []testapi.Package{
			{Name: "root-package", Version: "1.0.0"},
			{Name: fmt.Sprintf("intermediate-%d", findingIndex%5), Version: fmt.Sprintf("2.%d.0", findingIndex%3)},
			{Name: packageName, Version: packageVersion},
		},
		Source: testapi.DependencyPath,
	})
	if err != nil {
		tb.Fatalf("Failed to create dependency path evidence: %v", err)
	}
	return depPathEvidence
}

func Test_UfmPresenter_HumanReadable(t *testing.T) {
	ri := runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("1.1301.0"))

	lipgloss.SetHasDarkBackground(true)
	lipgloss.SetColorProfile(termenv.TrueColor)

	testCases := []struct {
		name              string
		expectedPath      string
		testResultPath    string
		includeIgnores    bool
		severityThreshold string
		remoteRepoUrl     string
	}{
		{
			name:              "cli",
			expectedPath:      "testdata/ufm/cli.human.readable",
			testResultPath:    "testdata/ufm/testresult_cli.json",
			includeIgnores:    false,
			severityThreshold: "",
			remoteRepoUrl:     "https://github.com/snyk/cli",
		},
		{
			name:              "webgoat",
			expectedPath:      "testdata/ufm/webgoat.ignore.human.readable",
			testResultPath:    "testdata/ufm/webgoat.ignore.testresult.json",
			includeIgnores:    true,
			severityThreshold: "medium",
		},
		{
			name:              "secrets",
			expectedPath:      "testdata/ufm/secrets.human.readable",
			testResultPath:    "testdata/ufm/secrets.testresult.json",
			includeIgnores:    true,
			severityThreshold: "",
		},
		{
			name:              "multi_project",
			expectedPath:      "testdata/ufm/multi_project.human.readable",
			testResultPath:    "testdata/ufm/multi_project.testresult.json",
			includeIgnores:    false,
			severityThreshold: "",
			remoteRepoUrl:     "https://github.com/snyk/multi-project",
		},
		{
			name:              "multi_project_with_asset",
			expectedPath:      "testdata/ufm/multi_project.with-asset.human.readable",
			testResultPath:    "testdata/ufm/multi_project.with-asset.testresult.json",
			includeIgnores:    false,
			severityThreshold: "",
			remoteRepoUrl:     "https://github.com/snyk/multi-project",
		},
		{
			name:              "secrets_duplicated_rules",
			expectedPath:      "testdata/ufm/secrets.duplicated-sarif-rules.human.readable",
			testResultPath:    "testdata/ufm/secrets.duplicated-sarif-rules.testresult.json",
			includeIgnores:    true,
			severityThreshold: "",
		},
		{
			name:              "secrets_with_report",
			expectedPath:      "testdata/ufm/secrets.with-report.human.readable",
			testResultPath:    "testdata/ufm/secrets.with-report.testresult.json",
			includeIgnores:    true,
			severityThreshold: "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.FileExists(t, tc.testResultPath, "fixture missing — regenerate via `make generate-fixture` (see CONTRIBUTING.md)")

			expectedBytes, err := os.ReadFile(tc.expectedPath)
			if os.IsNotExist(err) && regenerateExpectedFiles {
				expectedBytes = nil
			} else {
				assert.NoError(t, err)
			}

			testResultBytes, err := os.ReadFile(tc.testResultPath)
			assert.NoError(t, err)

			testResult, err := ufm.NewSerializableTestResultFromBytes(testResultBytes)
			assert.NoError(t, err)

			config := configuration.NewWithOpts()
			config.Set(configuration.ORGANIZATION_SLUG, "My Org")
			if tc.severityThreshold != "" {
				config.Set(configuration.FLAG_SEVERITY_THRESHOLD, tc.severityThreshold)
			}
			config.Set(configuration.FLAG_INCLUDE_IGNORES, tc.includeIgnores)
			if tc.remoteRepoUrl != "" {
				config.Set(configuration.FLAG_REMOTE_REPO_URL, tc.remoteRepoUrl)
			}

			writer := &bytes.Buffer{}

			presenter := presenters.NewUfmRenderer(testResult, config, writer, presenters.UfmWithRuntimeInfo(ri))
			err = presenter.RenderTemplate(presenters.DefaultTemplateFilesUfm, presenters.DefaultMimeType)
			assert.NoError(t, err)

			actualBytes := writer.Bytes()

			if regenerateExpectedFiles {
				if writeErr := os.WriteFile(tc.expectedPath, actualBytes, 0o644); writeErr != nil {
					t.Fatalf("failed to regenerate %s: %v", tc.expectedPath, writeErr)
				}
				t.Skipf("regenerated %s", tc.expectedPath)
			}

			assert.NotEmpty(t, actualBytes)

			assert.NotEmpty(t, expectedBytes)
			assert.Equal(t, string(expectedBytes), string(actualBytes))
		})
	}

	lipgloss.SetColorProfile(termenv.Ascii)
}

func Test_UfmPresenter_HTML(t *testing.T) {
	ri := runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("1.1301.0"))

	testCases := []struct {
		name              string
		testResultPath    string
		includeIgnores    bool
		severityThreshold string
		assertions        func(t *testing.T, output string)
	}{
		{
			name:           "cli_sca",
			testResultPath: "testdata/ufm/testresult_cli.json",
			assertions:     assertCLISCAHTMLContent,
		},
		{
			name:           "secrets",
			testResultPath: "testdata/ufm/secrets.testresult.json",
			assertions:     assertSecretsHTMLContent,
		},
		{
			name:           "multi_project",
			testResultPath: "testdata/ufm/multi_project.testresult.json",
			assertions:     assertMultiProjectHTMLContent,
		},
		{
			name:           "secrets_0findings",
			testResultPath: "testdata/ufm/secrets.0findings.testresult.json",
			assertions: func(t *testing.T, output string) {
				t.Helper()
				assert.Contains(t, output, "Snyk Test Report")
			},
		},
		{
			name:              "webgoat_with_ignores",
			testResultPath:    "testdata/ufm/webgoat.ignore.testresult.json",
			includeIgnores:    true,
			severityThreshold: "medium",
			assertions:        assertWebgoatIgnoredHTMLContent,
		},
		{
			name:           "webgoat_without_ignores",
			testResultPath: "testdata/ufm/webgoat.ignore.testresult.json",
			assertions:     assertWebgoatNoIgnoresHTMLContent,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.FileExists(t, tc.testResultPath, "fixture missing — regenerate via `make generate-fixture` (see CONTRIBUTING.md)")

			testResultBytes, err := os.ReadFile(tc.testResultPath)
			assert.NoError(t, err)

			testResult, err := ufm.NewSerializableTestResultFromBytes(testResultBytes)
			assert.NoError(t, err)

			config := configuration.NewWithOpts()
			if tc.severityThreshold != "" {
				config.Set(configuration.FLAG_SEVERITY_THRESHOLD, tc.severityThreshold)
			}
			config.Set(configuration.FLAG_INCLUDE_IGNORES, tc.includeIgnores)
			writer := &bytes.Buffer{}

			presenter := presenters.NewUfmRenderer(testResult, config, writer, presenters.UfmWithRuntimeInfo(ri))
			err = presenter.RenderTemplate(presenters.ApplicationHTMLTemplatesUfm, presenters.ApplicationHTMLMimeType)
			assert.NoError(t, err)

			validateHTMLOutput(t, writer.Bytes())

			if tc.assertions != nil {
				tc.assertions(t, writer.String())
			}
		})
	}
}

func Test_UfmPresenter_HTMLSnapshot(t *testing.T) {
	ri := runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("1.1301.0"))

	testCases := []struct {
		name              string
		expectedPath      string
		testResultPath    string
		includeIgnores    bool
		severityThreshold string
	}{
		{
			name:              "cli",
			expectedPath:      "testdata/ufm/cli.html",
			testResultPath:    "testdata/ufm/testresult_cli.json",
			includeIgnores:    false,
			severityThreshold: "",
		},
		{
			name:              "webgoat",
			expectedPath:      "testdata/ufm/webgoat.ignore.html",
			testResultPath:    "testdata/ufm/webgoat.ignore.testresult.json",
			includeIgnores:    true,
			severityThreshold: "medium",
		},
		{
			name:              "secrets",
			expectedPath:      "testdata/ufm/secrets.html",
			testResultPath:    "testdata/ufm/secrets.testresult.json",
			includeIgnores:    true,
			severityThreshold: "",
		},
		{
			name:              "multi_project",
			expectedPath:      "testdata/ufm/multi_project.html",
			testResultPath:    "testdata/ufm/multi_project.testresult.json",
			includeIgnores:    false,
			severityThreshold: "",
		},
		{
			name:              "secrets_duplicated_rules",
			expectedPath:      "testdata/ufm/secrets.duplicated-sarif-rules.html",
			testResultPath:    "testdata/ufm/secrets.duplicated-sarif-rules.testresult.json",
			includeIgnores:    true,
			severityThreshold: "",
		},
		{
			name:              "secrets_with_report",
			expectedPath:      "testdata/ufm/secrets.with-report.html",
			testResultPath:    "testdata/ufm/secrets.with-report.testresult.json",
			includeIgnores:    true,
			severityThreshold: "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.FileExists(t, tc.testResultPath, "fixture missing — regenerate via `make generate-fixture` (see CONTRIBUTING.md)")

			expectedBytes, err := os.ReadFile(tc.expectedPath)
			if os.IsNotExist(err) && regenerateExpectedFiles {
				expectedBytes = nil
			} else {
				assert.NoError(t, err)
			}

			testResultBytes, err := os.ReadFile(tc.testResultPath)
			assert.NoError(t, err)

			testResult, err := ufm.NewSerializableTestResultFromBytes(testResultBytes)
			assert.NoError(t, err)

			config := configuration.NewWithOpts()
			config.Set(configuration.ORGANIZATION_SLUG, "My Org")
			if tc.severityThreshold != "" {
				config.Set(configuration.FLAG_SEVERITY_THRESHOLD, tc.severityThreshold)
			}
			config.Set(configuration.FLAG_INCLUDE_IGNORES, tc.includeIgnores)

			writer := &bytes.Buffer{}

			presenter := presenters.NewUfmRenderer(testResult, config, writer, presenters.UfmWithRuntimeInfo(ri))
			err = presenter.RenderTemplate(presenters.ApplicationHTMLTemplatesUfm, presenters.ApplicationHTMLMimeType)
			assert.NoError(t, err)

			actualBytes := writer.Bytes()

			validateHTMLOutput(t, actualBytes)

			if regenerateExpectedFiles {
				if writeErr := os.WriteFile(tc.expectedPath, actualBytes, 0o644); writeErr != nil {
					t.Fatalf("failed to regenerate %s: %v", tc.expectedPath, writeErr)
				}
				t.Skipf("regenerated %s", tc.expectedPath)
			}

			assert.NotEmpty(t, actualBytes)

			assert.NotEmpty(t, expectedBytes)
			assert.Equal(t, string(expectedBytes), string(actualBytes))
		})
	}
}

func assertCLISCAHTMLContent(t *testing.T, output string) {
	t.Helper()

	// Page structure
	assert.Contains(t, output, "Snyk Test Report")
	assert.Contains(t, output, "<!doctype html>")
	assert.Contains(t, output, `<svg width="68" height="35"`, "Snyk logo SVG should be present")
	assert.Contains(t, output, `href="https://snyk.io"`, "Snyk logo should link to snyk.io")
	assert.Contains(t, output, `<meta name="description" content="9 open issues.">`, "expected meta description with issue count")

	// Metadata from fixture
	assert.Contains(t, output, "package.json")
	assert.Contains(t, output, "552")

	// Known vulnerability IDs must appear
	expectedIDs := []string{
		"SNYK-JS-BRACEEXPANSION-9789073",
		"SNYK-JS-COOKIE-13271683",
		"SNYK-JS-DEBUG-14214893",
		"SNYK-JS-GOT-2932019",
		"SNYK-JS-MARKED-2342082",
		"SNYK-JS-ASYNC-12239908",
		"SNYK-JS-LODASH-12239302",
	}
	for _, id := range expectedIDs {
		assert.Contains(t, output, id, "expected vulnerability ID %s in HTML output", id)
	}

	// Issue titles
	assert.Contains(t, output, "Directory Traversal")
	assert.Contains(t, output, "Open Redirect")
	assert.Contains(t, output, "Arbitrary Code Injection")
	assert.Contains(t, output, "Denial of Service (DoS)")

	// Severity badges
	assert.Contains(t, output, "#CE5019", "expected HIGH severity color")
	assert.Contains(t, output, "#D68000", "expected MEDIUM severity color")
	assert.Contains(t, output, "#88879E", "expected LOW severity color")
	assert.Contains(t, output, "HIGH")
	assert.Contains(t, output, "MEDIUM")
	assert.Contains(t, output, "LOW")

	// Component names
	assert.Contains(t, output, "brace-expansion")
	assert.Contains(t, output, "async")
	assert.Contains(t, output, "cookie")
	assert.Contains(t, output, "lodash")

	// Issue card count: 9 unique issues expected
	cardCount := strings.Count(output, "issue-card")
	assert.GreaterOrEqual(t, cardCount, 9, "expected at least 9 issue cards (open issues)")

	// Markdown is rendered as HTML, not plaintext
	assert.Contains(t, output, "<h2>Overview</h2>", "expected markdown headings rendered as HTML")
	assert.Contains(t, output, "<h2>Remediation</h2>", "expected Remediation heading rendered")

	// CWE identifiers
	assert.Contains(t, output, "CWE-601", "expected CWE identifier on card")

	// Reachability indicator
	assert.Contains(t, output, "No Path Found", "expected reachability indicator for no_info")

	// Vulnerability link
	assert.Contains(t, output, `href="https://snyk.io/vuln/SNYK-JS-BRACEEXPANSION-9789073"`, "expected snyk.io vuln link")
	assert.Contains(t, output, "More about this vulnerability", "expected vuln link text")
}

func assertSecretsHTMLContent(t *testing.T, output string) {
	t.Helper()

	assert.Contains(t, output, "Snyk Test Report")

	// Secret finding titles
	assert.Contains(t, output, "Generic API Key")
	assert.Contains(t, output, "Generic Secret")

	// Source locations (secrets have file paths, not dependency paths)
	assert.Contains(t, output, "config.env")
	assert.Contains(t, output, "aws_keys.txt")
}

func assertMultiProjectHTMLContent(t *testing.T, output string) {
	t.Helper()

	assert.Contains(t, output, "Snyk Test Report")

	// Multiple result sections for 7 test results
	sectionCount := strings.Count(output, "result-section")
	assert.Equal(t, 7, sectionCount, "expected 7 result sections for multi-project fixture")

	// Target files from different sub-projects
	assert.Contains(t, output, "ghost/package.json")
	assert.Contains(t, output, "golang/go.mod")
	assert.Contains(t, output, "maven/pom.xml")
	assert.Contains(t, output, "python/requirements.txt")
}

func assertWebgoatIgnoredHTMLContent(t *testing.T, output string) {
	t.Helper()

	assert.Contains(t, output, "Snyk Test Report")

	// Meta description includes both open and ignored counts
	assert.Contains(t, output, `open issues, `, "expected open count in meta description")
	assert.Contains(t, output, ` ignored.`, "expected ignored count in meta description")

	// Open issues should still be present
	assert.Contains(t, output, "SNYK-JAVA-COMTHOUGHTWORKSXSTREAM-1040458")
	assert.Contains(t, output, "Deserialization of Untrusted Data")

	// Ignored sections should be rendered as sibling details blocks
	assert.Contains(t, output, "Ignored Security Issues", "expected ignored security issues header")
	assert.Contains(t, output, "Ignored License Issues", "expected ignored license issues header")

	// Ignored issue IDs must appear
	ignoredIDs := []string{
		"SNYK-JAVA-COMTHOUGHTWORKSXSTREAM-1088330",
		"SNYK-JAVA-ORGAPACHETOMCATEMBED-13723930",
		"SNYK-JAVA-ORGBITBUCKETBC-6139942",
		"SNYK-JAVA-ORGJRUBY-10557729",
		"snyk:lic:maven:org.hibernate.common:hibernate-commons-annotations:LGPL-2.1",
	}
	for _, id := range ignoredIDs {
		assert.Contains(t, output, id, "expected ignored issue ID %s in HTML output", id)
	}

	// Ignored badge (rendered as HTML elements, not CSS class definitions)
	ignoredBadgeCount := strings.Count(output, `<span class="ignored-badge">`)
	assert.Equal(t, 5, ignoredBadgeCount, "expected 5 ignored badges (4 security + 1 license)")

	// Ignore details metadata
	assert.Contains(t, output, `<div class="ignore-details">`, "expected ignore details section")
	assert.Contains(t, output, "Does not apply", "expected ignore justification")
	assert.Contains(t, output, "False positive", "expected ignore justification")
	assert.Contains(t, output, "Is not used", "expected ignore justification")
	assert.Contains(t, output, "None Given", "expected ignore justification")
	assert.Contains(t, output, "License issue", "expected ignore justification")

	// Ignore reason types (categories)
	assert.Contains(t, output, "wont-fix", "expected ignore reason type")
	assert.Contains(t, output, "not-vulnerable", "expected ignore reason type")

	// Ignored by
	assert.Contains(t, output, "Catalin", "expected ignored-by user name")

	// Expiration dates
	assert.Contains(t, output, "November 10, 2026", "expected ignore expiration date")
	assert.Contains(t, output, "December 12, 2026", "expected ignore expiration date")
	assert.Contains(t, output, "Does not expire", "expected never-expire text")

	// Ignored on dates
	assert.Contains(t, output, "November 19, 2025", "expected ignored-on date")
	assert.Contains(t, output, "November 11, 2025", "expected ignored-on date")

	// Summary should show ignored count with severity badges in project summary
	assert.Contains(t, output, `<span class="summary-label ignored-label">Ignored issues: `, "expected ignored summary row")
	assert.Contains(t, output, `project-summary`, "expected unified project summary")

	// Issue cards with ignored class
	ignoredCardCount := strings.Count(output, `issue-card severity--`)
	assert.GreaterOrEqual(t, ignoredCardCount, 5, "expected at least 5 ignored issue cards plus open cards")

	// License issues use distinct link text
	assert.Contains(t, output, "More about this license issue", "expected license-specific link text")
	assert.Contains(t, output, "More about this vulnerability", "expected vulnerability link text for SCA issues")
}

func assertWebgoatNoIgnoresHTMLContent(t *testing.T, output string) {
	t.Helper()

	assert.Contains(t, output, "Snyk Test Report")

	// Open issues should be present
	assert.Contains(t, output, "SNYK-JAVA-COMTHOUGHTWORKSXSTREAM-1040458")

	// Ignored sections should NOT be rendered as HTML elements (CSS class defs in <style> are OK)
	assert.NotContains(t, output, "Ignored Security Issues", "ignored security section should not render without include-ignores")
	assert.NotContains(t, output, "Ignored License Issues", "ignored license section should not render without include-ignores")
	assert.NotContains(t, output, `<span class="ignored-badge">`, "ignored badge element should not render without include-ignores")
	assert.NotContains(t, output, `<div class="ignore-details">`, "ignore details element should not render without include-ignores")
	assert.NotContains(t, output, `<span class="summary-label ignored-label">`, "ignored summary label should not render without include-ignores")

	// Ignored issue IDs should NOT appear as card content (they are suppressed)
	assert.NotContains(t, output, "SNYK-JAVA-COMTHOUGHTWORKSXSTREAM-1088330",
		"suppressed issue should not appear without include-ignores")
}

func Test_HTMLTemplateFunctions(t *testing.T) {
	t.Run("severityColor", func(t *testing.T) {
		tests := []struct {
			input    string
			expected string
		}{
			{"critical", "#AB1A1A"},
			{"CRITICAL", "#AB1A1A"},
			{"high", "#CE5019"},
			{"HIGH", "#CE5019"},
			{"medium", "#D68000"},
			{"low", "#88879E"},
			{"unknown", "#88879E"},
			{"", "#88879E"},
		}
		for _, tc := range tests {
			t.Run(tc.input, func(t *testing.T) {
				assert.Equal(t, tc.expected, presenters.SeverityColor(tc.input))
			})
		}
	})

	t.Run("truncateText", func(t *testing.T) {
		tests := []struct {
			input    string
			maxLen   int
			expected string
		}{
			{"short", 10, "short"},
			{"exactly10!", 10, "exactly10!"},
			{"this is a longer string", 10, "this is a ..."},
			{"", 10, ""},
		}
		for _, tc := range tests {
			t.Run(tc.input, func(t *testing.T) {
				assert.Equal(t, tc.expected, presenters.TruncateText(tc.input, tc.maxLen))
			})
		}
	})

	t.Run("markdownToHTML", func(t *testing.T) {
		tests := []struct {
			name     string
			input    string
			contains []string
			excludes []string
		}{
			{
				name:     "heading",
				input:    "## Overview\nSome text.",
				contains: []string{"<h2>Overview</h2>", "<p>Some text.</p>"},
			},
			{
				name:     "fenced code block",
				input:    "Text\n```js\nconst x = 1;\n```\nMore text.",
				contains: []string{"<pre><code>", "const x = 1;", "</code></pre>", "<p>More text.</p>"},
			},
			{
				name:     "inline code",
				input:    "Upgrade `got` to version 11.8.5.",
				contains: []string{"<code>got</code>"},
			},
			{
				name:     "bold",
				input:    "This is **important** text.",
				contains: []string{"<strong>important</strong>"},
			},
			{
				name:     "link",
				input:    "[GitHub](https://github.com)",
				contains: []string{`<a href="https://github.com"`, `target="_blank"`, ">GitHub</a>"},
			},
			{
				name:     "unordered list",
				input:    "- Item one\n- Item two",
				contains: []string{"<ul>", "<li>Item one</li>", "<li>Item two</li>", "</ul>"},
			},
			{
				name:     "ordered list",
				input:    "1. First\n2. Second\n3. Third",
				contains: []string{"<ol>", "<li>First</li>", "<li>Second</li>", "<li>Third</li>", "</ol>"},
			},
			{
				name:     "table",
				input:    "| Name | Value |\n|---|---|\n| foo | bar |\n| baz | qux |",
				contains: []string{"<table>", "<thead>", "<th>Name</th>", "<th>Value</th>", "</thead>", "<tbody>", "<td>foo</td>", "<td>bar</td>", "<td>baz</td>", "<td>qux</td>", "</tbody>", "</table>"},
			},
			{
				name:     "table without separator",
				input:    "| A | B |\n| 1 | 2 |",
				contains: []string{"<table>", "<th>A</th>", "<td>1</td>"},
			},
			{
				name:     "horizontal rule",
				input:    "Before\n---\nAfter",
				contains: []string{"<hr>"},
			},
			{
				name:     "XSS prevention",
				input:    "<script>alert('xss')</script>",
				contains: []string{"&lt;script&gt;"},
			},
			{
				name:     "link with angle brackets",
				input:    "[click](javascript:alert(1))",
				contains: []string{"javascript:alert(1)"},
			},
			{
				name:     "entity-encoded javascript link blocked",
				input:    "[click](javascript&amp;colon;alert(1))",
				contains: []string{"click", "javascript&amp;amp;colon;alert(1)"},
				excludes: []string{`<a href="`},
			},
			{
				name:     "protocol-relative URL blocked",
				input:    "[click](//evil.com/phish)",
				contains: []string{"click (//evil.com/phish)"},
			},
			{
				name:     "URL with balanced parentheses",
				input:    "[info](https://en.wikipedia.org/wiki/SQL_(topic))",
				contains: []string{`href="https://en.wikipedia.org/wiki/SQL_(topic)"`},
			},
			{
				name:     "bold in link text not in href",
				input:    "[**bold text**](https://example.com)",
				contains: []string{`href="https://example.com"`, "<strong>bold text</strong>"},
			},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				result := string(presenters.MarkdownToHTML(tc.input))
				for _, expected := range tc.contains {
					assert.Contains(t, result, expected)
				}
				for _, unexpected := range tc.excludes {
					assert.NotContains(t, result, unexpected)
				}
			})
		}

		t.Run("XSS_no_raw_script_tag", func(t *testing.T) {
			result := string(presenters.MarkdownToHTML("<script>alert('xss')</script>"))
			assert.NotContains(t, result, "<script>")
		})
	})
}

func sarifToUFM(t *testing.T, filename string, resultMetaData *scan.ResultMetaData) testapi.TestResult {
	t.Helper()

	sarifBytes, err := os.ReadFile(filename)
	require.NoError(t, err)

	var sarifDoc sarif.SarifDocument
	err = json.Unmarshal(sarifBytes, &sarifDoc)
	require.NoError(t, err)

	summary := sarif_utils.CreateCodeSummary(&sarifDoc, "/path/to/project")
	result, err := ufm.TransformToUFMFromSarif(&sarifDoc, summary)
	require.NoError(t, err)

	if resultMetaData != nil {
		if len(resultMetaData.WebUiUrl) > 0 {
			result.SetMetadata("report-url", "https://app.snyk.io"+resultMetaData.WebUiUrl)
		}
		if len(resultMetaData.ProjectId) > 0 {
			result.SetMetadata("projectid", resultMetaData.ProjectId)
		}
		if len(resultMetaData.SnapshotId) > 0 {
			result.SetMetadata("snapshotid", resultMetaData.SnapshotId)
		}
	}

	return result
}

func Test_UfmPresenter_SarifFromSarifInput(t *testing.T) {
	ri := runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("1.1301.0"))

	testCases := []struct {
		name       string
		sarifInput string
		metadata   *scan.ResultMetaData
	}{
		{
			name:       "high_and_medium_issues",
			sarifInput: "testdata/4-high-5-medium.json",
		},
		{
			name:       "low_issues",
			sarifInput: "testdata/3-low-issues.json",
		},
		{
			name:       "with_ignores",
			sarifInput: "testdata/with-ignores.json",
		},
		{
			name:       "with_report_metadata",
			sarifInput: "testdata/4-high-5-medium.json",
			metadata: &scan.ResultMetaData{
				WebUiUrl:   "/org/test-org/project/abc-123",
				ProjectId:  "abc-123",
				SnapshotId: "snap-456",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sarifBytes, err := os.ReadFile(tc.sarifInput)
			require.NoError(t, err)

			var sarifDoc sarif.SarifDocument
			require.NoError(t, json.Unmarshal(sarifBytes, &sarifDoc))

			summary := sarif_utils.CreateCodeSummary(&sarifDoc, "/path/to/project")
			summaryBytes, err := json.Marshal(summary)
			require.NoError(t, err)

			// Pipeline 1: SARIF → UFM → SARIF
			ufmResult := sarifToUFM(t, tc.sarifInput, tc.metadata)

			ufmWriter := &bytes.Buffer{}
			ufmPresenter := presenters.NewUfmRenderer(
				[]testapi.TestResult{ufmResult},
				configuration.NewWithOpts(),
				ufmWriter,
				presenters.UfmWithRuntimeInfo(ri),
			)
			err = ufmPresenter.RenderTemplate(presenters.ApplicationSarifTemplatesUfm, presenters.ApplicationSarifMimeType)
			require.NoError(t, err)

			ufmOutput := ufmWriter.Bytes()
			assert.NotEmpty(t, ufmOutput)

			var ufmSarif map[string]interface{}
			require.NoError(t, json.Unmarshal(ufmOutput, &ufmSarif))

			// Pipeline 2: SARIF → Local Findings → SARIF
			lf, err := localworkflows.TransformSarifToLocalFindingModel(sarifBytes, summaryBytes)
			require.NoError(t, err)

			if tc.metadata != nil {
				lfConfig := configuration.NewWithOpts()
				lfConfig.Set(configuration.WEB_APP_URL, "https://app.snyk.io")
				local_models.TranslateMetadataToLocalFindingModel(tc.metadata, &lf, lfConfig)
			}

			lfWriter := &bytes.Buffer{}
			lfPresenter := presenters.NewLocalFindingsRenderer(
				[]*local_models.LocalFinding{&lf},
				configuration.NewWithOpts(),
				lfWriter,
				presenters.WithRuntimeInfo(ri),
			)
			err = lfPresenter.RenderTemplate(presenters.ApplicationSarifTemplates, presenters.ApplicationSarifMimeType)
			require.NoError(t, err)

			lfOutput := lfWriter.Bytes()
			assert.NotEmpty(t, lfOutput)

			var lfSarif map[string]interface{}
			require.NoError(t, json.Unmarshal(lfOutput, &lfSarif))

			// Normalize both SARIF documents for order-independent comparison.
			ufmNorm := normalizeSarifJSON(ufmSarif)
			lfNorm := normalizeSarifJSON(lfSarif)

			ufmPretty, err := json.MarshalIndent(ufmNorm, "", "  ")
			require.NoError(t, err)
			lfPretty, err := json.MarshalIndent(lfNorm, "", "  ")
			require.NoError(t, err)

			assert.Equal(t, string(lfPretty), string(ufmPretty),
				"normalized SARIF output should be identical between LF and UFM pipelines")
		})
	}
}

func normalizeSarifJSON(data interface{}) interface{} {
	return normalizeSarifJSONInner(data, "")
}

var automationIDIndexRe = regexp.MustCompile(`^(Snyk/[^/]+)/\d+/`)

// automationIDTimestampRe matches the trailing timestamp that
// getAutomationDetailsId stamps onto every automation-details ID. It has
// second resolution and is taken at render time, so the two pipelines disagree
// whenever a second boundary falls between their two renders.
var automationIDTimestampRe = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)

func normalizeSarifJSONInner(data interface{}, parentKey string) interface{} {
	switch v := data.(type) {
	case map[string]interface{}:
		result := make(map[string]interface{}, len(v))
		for key, val := range v {
			// Generic array sorting below can reorder the rules array. A focused
			// presenter test validates that each emitted ruleIndex points at the
			// matching rule, so omit the positional index from this parity check.
			if key == "ruleIndex" {
				continue
			}
			result[key] = normalizeSarifJSONInner(val, key)
		}
		return result
	case []interface{}:
		normalized := make([]interface{}, len(v))
		for i, item := range v {
			normalized[i] = normalizeSarifJSONInner(item, parentKey)
		}
		sort.Slice(normalized, func(i, j int) bool {
			iBytes, _ := json.Marshal(normalized[i]) //nolint:errcheck // test helper, ok to ignore
			jBytes, _ := json.Marshal(normalized[j]) //nolint:errcheck // test helper, ok to ignore
			return string(iBytes) < string(jBytes)
		})
		return normalized
	case string:
		if parentKey == "id" {
			normalized := automationIDIndexRe.ReplaceAllString(v, "${1}/")
			return automationIDTimestampRe.ReplaceAllString(normalized, "*")
		}
		return data
	default:
		return data
	}
}

func Test_UfmPresenter_SarifFromSarifInput_JSONRoundTrip(t *testing.T) {
	ri := runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("1.1301.0"))

	sarifFiles := []string{
		"testdata/4-high-5-medium.json",
		"testdata/with-ignores.json",
	}
	for _, sarifFile := range sarifFiles {
		t.Run(filepath.Base(sarifFile), func(t *testing.T) {
			ufmResult := sarifToUFM(t, sarifFile, nil)

			serialized, err := ufm.NewSerializableTestResult(context.Background(), ufmResult)
			require.NoError(t, err)

			jsonBytes, err := json.Marshal([]testapi.TestResult{serialized})
			require.NoError(t, err)

			deserialized, err := ufm.NewSerializableTestResultFromBytes(jsonBytes)
			require.NoError(t, err)

			writer := &bytes.Buffer{}
			presenter := presenters.NewUfmRenderer(
				deserialized,
				configuration.NewWithOpts(),
				writer,
				presenters.UfmWithRuntimeInfo(ri),
			)
			err = presenter.RenderTemplate(presenters.ApplicationSarifTemplatesUfm, presenters.ApplicationSarifMimeType)
			require.NoError(t, err, "rendering after JSON round-trip should not fail")

			var result map[string]interface{}
			require.NoError(t, json.Unmarshal(writer.Bytes(), &result), "output should be valid JSON")
		})
	}
}

// renderUfmSarifFromSarifDoc runs the SARIF -> UFM -> SARIF pipeline and
// returns the parsed output document.
func renderUfmSarifFromSarifDoc(t *testing.T, input *sarif.SarifDocument) map[string]interface{} {
	t.Helper()

	summary := sarif_utils.CreateCodeSummary(input, "/path/to/project")
	result, err := ufm.TransformToUFMFromSarif(input, summary)
	require.NoError(t, err)

	writer := &bytes.Buffer{}
	presenter := presenters.NewUfmRenderer(
		[]testapi.TestResult{result},
		configuration.NewWithOpts(),
		writer,
		presenters.UfmWithRuntimeInfo(runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("test"))),
	)
	require.NoError(t, presenter.RenderTemplate(presenters.ApplicationSarifTemplatesUfm, presenters.ApplicationSarifMimeType))

	var output map[string]interface{}
	require.NoError(t, json.Unmarshal(writer.Bytes(), &output))
	return output
}

func loadSarifDoc(t *testing.T, path string) *sarif.SarifDocument {
	t.Helper()

	sarifBytes, err := os.ReadFile(path)
	require.NoError(t, err)

	var input sarif.SarifDocument
	require.NoError(t, json.Unmarshal(sarifBytes, &input))
	require.NotEmpty(t, input.Runs)
	require.NotEmpty(t, input.Runs[0].Results)
	return &input
}

// Test_UfmPresenter_SarifRuleIndexAddressesEmittedRules guards against emitting
// the input SARIF's rule index verbatim. The rules array we render only holds
// the rules that produced findings, so an input catalog containing rules
// without findings shifts every index.
func Test_UfmPresenter_SarifRuleIndexAddressesEmittedRules(t *testing.T) {
	input := loadSarifDoc(t, "testdata/4-high-5-medium.json")
	input.Runs[0].Tool.Driver.Rules = append([]sarif.Rule{{ID: "unused/rule"}}, input.Runs[0].Tool.Driver.Rules...)
	for index := range input.Runs[0].Results {
		input.Runs[0].Results[index].RuleIndex++
	}

	run := requireStringMap(t, requireInterfaceSlice(t, renderUfmSarifFromSarifDoc(t, input)["runs"])[0])
	driver := requireStringMap(t, requireStringMap(t, run["tool"])["driver"])
	rules := requireInterfaceSlice(t, driver["rules"])

	results := requireInterfaceSlice(t, run["results"])
	require.NotEmpty(t, results)
	for _, rawResult := range results {
		result := requireStringMap(t, rawResult)
		ruleIndex := int(requireFloat64(t, result["ruleIndex"]))
		require.Less(t, ruleIndex, len(rules))
		assert.Equal(t, result["ruleId"], requireStringMap(t, rules[ruleIndex])["id"])
	}
}

// Test_UfmPresenter_SarifRendersPartialMessagesAndRegions covers the two SARIF
// shapes where a field the template used to depend on is absent: a message with
// markdown but no text, and a region with a startColumn but no endLine.
func Test_UfmPresenter_SarifRendersPartialMessagesAndRegions(t *testing.T) {
	input := loadSarifDoc(t, "testdata/4-high-5-medium.json")
	require.NotEmpty(t, input.Runs[0].Results[0].Locations)
	input.Runs[0].Results[0].Message.Text = ""
	input.Runs[0].Results[0].Message.Markdown = "markdown only"
	input.Runs[0].Results[0].Locations[0].PhysicalLocation.Region.EndLine = 0
	input.Runs[0].Results[0].Locations[0].PhysicalLocation.Region.StartColumn = 3
	input.Runs[0].Results[0].Locations[0].PhysicalLocation.Region.EndColumn = 4

	run := requireStringMap(t, requireInterfaceSlice(t, renderUfmSarifFromSarifDoc(t, input)["runs"])[0])

	var markdownResult map[string]interface{}
	for _, rawResult := range requireInterfaceSlice(t, run["results"]) {
		candidate := requireStringMap(t, rawResult)
		if requireStringMap(t, candidate["message"])["markdown"] == "markdown only" {
			markdownResult = candidate
			break
		}
	}
	require.NotNil(t, markdownResult, "markdown must survive even when the message has no text")

	location := requireStringMap(t, requireInterfaceSlice(t, markdownResult["locations"])[0])
	region := requireStringMap(t, requireStringMap(t, location["physicalLocation"])["region"])
	assert.Equal(t, float64(3), region["startColumn"])
	assert.NotContains(t, region, "endLine")
}

// Test_UfmPresenter_SarifRendersEmptyCoverage keeps the run-level coverage
// array for Code results even when empty, matching local_finding.sarif.tmpl.
func Test_UfmPresenter_SarifRendersEmptyCoverage(t *testing.T) {
	input := loadSarifDoc(t, "testdata/4-high-5-medium.json")
	input.Runs[0].Properties.Coverage = nil

	run := requireStringMap(t, requireInterfaceSlice(t, renderUfmSarifFromSarifDoc(t, input)["runs"])[0])

	properties := requireStringMap(t, run["properties"])
	assert.Empty(t, properties["coverage"])
}

func requireStringMap(t *testing.T, value interface{}) map[string]interface{} {
	t.Helper()
	result, ok := value.(map[string]interface{})
	require.True(t, ok)
	return result
}

func requireInterfaceSlice(t *testing.T, value interface{}) []interface{} {
	t.Helper()
	result, ok := value.([]interface{})
	require.True(t, ok)
	return result
}

func requireFloat64(t *testing.T, value interface{}) float64 {
	t.Helper()
	result, ok := value.(float64)
	require.True(t, ok)
	return result
}

// Test_UfmPresenter_SarifKeepsCodeIdentityWithoutFindings pins that a Code
// run with no findings still renders as SnykCode with its coverage, as the
// product cannot be inferred from findings in that case.
func Test_UfmPresenter_SarifKeepsCodeIdentityWithoutFindings(t *testing.T) {
	result := sarifToUFM(t, "testdata/no-issues.json", nil)

	writer := &bytes.Buffer{}
	presenter := presenters.NewUfmRenderer(
		[]testapi.TestResult{result},
		configuration.NewWithOpts(),
		writer,
		presenters.UfmWithRuntimeInfo(runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("test"))),
	)
	require.NoError(t, presenter.RenderTemplate(presenters.ApplicationSarifTemplatesUfm, presenters.ApplicationSarifMimeType))

	var output map[string]interface{}
	require.NoError(t, json.Unmarshal(writer.Bytes(), &output))
	run := requireStringMap(t, requireInterfaceSlice(t, output["runs"])[0])

	driver := requireStringMap(t, requireStringMap(t, run["tool"])["driver"])
	assert.Equal(t, "SnykCode", driver["name"])
	assert.NotEmpty(t, requireStringMap(t, run["properties"])["coverage"])
}

// Test_UfmPresenter_SarifOmitsCodePropertiesForOtherFindingTypes pins that
// non-Code results keep the SARIF shape they had before Code support: no
// run-level coverage and no result-level properties.
func Test_UfmPresenter_SarifOmitsCodePropertiesForOtherFindingTypes(t *testing.T) {
	for _, path := range []string{
		"testdata/ufm/webgoat.testresult.json",
		"testdata/ufm/secrets.testresult.json",
	} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			testResultBytes, err := os.ReadFile(path)
			require.NoError(t, err)
			testResults, err := ufm.NewSerializableTestResultFromBytes(testResultBytes)
			require.NoError(t, err)

			writer := &bytes.Buffer{}
			presenter := presenters.NewUfmRenderer(
				testResults,
				configuration.NewWithOpts(),
				writer,
				presenters.UfmWithRuntimeInfo(runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("test"))),
			)
			require.NoError(t, presenter.RenderTemplate(presenters.ApplicationSarifTemplatesUfm, presenters.ApplicationSarifMimeType))

			var output map[string]interface{}
			require.NoError(t, json.Unmarshal(writer.Bytes(), &output))

			for _, rawRun := range requireInterfaceSlice(t, output["runs"]) {
				run := requireStringMap(t, rawRun)
				assert.NotContains(t, run, "properties")
				for _, rawResult := range requireInterfaceSlice(t, run["results"]) {
					assert.NotContains(t, requireStringMap(t, rawResult), "properties")
				}
			}
		})
	}
}

// Test_UfmPresenter_SarifSurfacesInvalidCoverageMetadata pins that coverage the
// renderer cannot decode aborts the render instead of quietly rendering an
// empty coverage array. The shape below is what a JSON round-trip produces when
// the metadata does not match the coverage contract.
func Test_UfmPresenter_SarifSurfacesInvalidCoverageMetadata(t *testing.T) {
	result := sarifToUFM(t, "testdata/4-high-5-medium.json", nil)
	result.SetMetadata("coverage", []interface{}{map[string]interface{}{"files": "not-a-number"}})

	writer := &bytes.Buffer{}
	presenter := presenters.NewUfmRenderer(
		[]testapi.TestResult{result},
		configuration.NewWithOpts(),
		writer,
		presenters.UfmWithRuntimeInfo(runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("test"))),
	)
	assert.Error(t, presenter.RenderTemplate(presenters.ApplicationSarifTemplatesUfm, presenters.ApplicationSarifMimeType))
}

func Test_UfmPresenter_HumanReadableFromSarifInput(t *testing.T) {
	ri := runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("1.1301.0"))
	lipgloss.SetHasDarkBackground(true)
	lipgloss.SetColorProfile(termenv.Ascii)

	testCases := []struct {
		name             string
		sarifInput       string
		metadata         *scan.ResultMetaData
		includeIgnores   bool
		expectReportLink bool
	}{
		{
			name:       "renders_findings",
			sarifInput: "testdata/4-high-5-medium.json",
		},
		{
			name:           "renders_with_ignores",
			sarifInput:     "testdata/with-ignores.json",
			includeIgnores: true,
		},
		{
			name:       "renders_report_link",
			sarifInput: "testdata/4-high-5-medium.json",
			metadata: &scan.ResultMetaData{
				WebUiUrl:  "/org/test-org/project/abc-123",
				ProjectId: "abc-123",
			},
			expectReportLink: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := sarifToUFM(t, tc.sarifInput, tc.metadata)

			config := configuration.NewWithOpts()
			config.Set(configuration.ORGANIZATION_SLUG, "test-org")
			config.Set(configuration.FLAG_INCLUDE_IGNORES, tc.includeIgnores)

			writer := &bytes.Buffer{}

			presenter := presenters.NewUfmRenderer(
				[]testapi.TestResult{result},
				config,
				writer,
				presenters.UfmWithRuntimeInfo(ri),
			)
			err := presenter.RenderTemplate(presenters.DefaultTemplateFilesUfm, presenters.DefaultMimeType)
			require.NoError(t, err)

			output := writer.String()
			assert.NotEmpty(t, output)

			if tc.expectReportLink {
				assert.Contains(t, output, "https://app.snyk.io/org/test-org/project/abc-123")
			}
		})
	}
}

func Test_UfmPresenter_HTMLFromSarifInput(t *testing.T) {
	ri := runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("1.1301.0"))

	result := sarifToUFM(t, "testdata/4-high-5-medium.json", nil)

	config := configuration.NewWithOpts()
	writer := &bytes.Buffer{}

	presenter := presenters.NewUfmRenderer(
		[]testapi.TestResult{result},
		config,
		writer,
		presenters.UfmWithRuntimeInfo(ri),
	)
	err := presenter.RenderTemplate(presenters.ApplicationHTMLTemplatesUfm, presenters.ApplicationHTMLMimeType)
	require.NoError(t, err)
	validateHTMLOutput(t, writer.Bytes())
}

func Test_UfmPresenter_RegisterMimeType(t *testing.T) {
	config := configuration.NewWithOpts()
	writer := &bytes.Buffer{}
	p := presenters.NewUfmRenderer(nil, config, writer)

	t.Run("rejects double-registration of the HTML mime type", func(t *testing.T) {
		err := p.RegisterMimeType(presenters.ApplicationHTMLMimeType, func() (*template.Template, template.FuncMap, error) {
			return nil, nil, nil
		})
		assert.Error(t, err)
	})

	t.Run("registering a new mime type succeeds", func(t *testing.T) {
		err := p.RegisterMimeType("mymime", func() (*template.Template, template.FuncMap, error) {
			return nil, nil, nil
		})
		assert.NoError(t, err)
	})
}

// Test_UfmPresenter_Sarif_SuppressionProperties asserts the suppression property bag
// directly. Test_UfmPresenter_Sarif cannot cover it: normalizeSuppressions either
// deletes the "suppressions" key or drops the whole suppressed result, so the block is
// invisible to that suite.
func Test_UfmPresenter_Sarif_SuppressionProperties(t *testing.T) {
	ri := runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("1.1301.0"))

	renderProperties := func(t *testing.T, testResultPath string) []map[string]interface{} {
		t.Helper()

		testResultBytes, err := os.ReadFile(testResultPath)
		require.NoError(t, err)

		testResult, err := ufm.NewSerializableTestResultFromBytes(testResultBytes)
		require.NoError(t, err)

		writer := &bytes.Buffer{}
		presenter := presenters.NewUfmRenderer(testResult, configuration.NewWithOpts(), writer,
			presenters.UfmWithRuntimeInfo(ri))
		require.NoError(t, presenter.RenderTemplate(presenters.ApplicationSarifTemplatesUfm, presenters.ApplicationSarifMimeType))

		// Guards the hand-chained commas in the suppression properties block: a stray or
		// missing comma shows up here as invalid JSON rather than as a subtle diff.
		var sarif map[string]interface{}
		require.NoError(t, json.Unmarshal(writer.Bytes(), &sarif), "rendered SARIF is not valid JSON:\n%s", writer.String())
		validateSarifData(t, writer.Bytes())

		properties := []map[string]interface{}{}
		for _, runAny := range sarif["runs"].([]interface{}) { //nolint:errcheck // test helper over validated SARIF
			run := runAny.(map[string]interface{})                     //nolint:errcheck // test helper over validated SARIF
			for _, resultAny := range run["results"].([]interface{}) { //nolint:errcheck // test helper over validated SARIF
				result := resultAny.(map[string]interface{}) //nolint:errcheck // test helper over validated SARIF
				suppressions, ok := result["suppressions"].([]interface{})
				if !ok {
					continue
				}
				for _, suppressionAny := range suppressions {
					suppression := suppressionAny.(map[string]interface{}) //nolint:errcheck // test helper over validated SARIF
					if props, ok := suppression["properties"].(map[string]interface{}); ok {
						properties = append(properties, props)
					}
				}
			}
		}
		return properties
	}

	t.Run("reviewed ignore emits reviewedOn and reviewedBy", func(t *testing.T) {
		properties := renderProperties(t, "testdata/ufm/secrets.reviewed-ignore.testresult.json")
		require.Len(t, properties, 1, "expected exactly one suppression carrying a property bag")
		props := properties[0]

		assert.Equal(t, "wont-fix", props["category"])
		assert.Equal(t, "2026-02-05T15:38:05Z", props["ignoredOn"])
		assert.Equal(t, "2027-09-09T00:00:00Z", props["expiration"])
		assert.Equal(t, map[string]interface{}{
			"name":  "Someone",
			"email": "someone@snyk.io",
		}, props["ignoredBy"])

		assert.Equal(t, "2026-02-06T09:14:22Z", props["reviewedOn"])
		assert.Equal(t, map[string]interface{}{
			"name":  "Jane Reviewer",
			"email": "jane.reviewer@snyk.io",
		}, props["reviewedBy"])
	})

	// An unreviewed ignore must not gain empty reviewer keys.
	t.Run("unreviewed ignore omits both reviewer properties", func(t *testing.T) {
		properties := renderProperties(t, "testdata/ufm/secrets.testresult.json")
		require.Len(t, properties, 1)
		props := properties[0]

		assert.Contains(t, props, "ignoredBy")
		assert.NotContains(t, props, "reviewedOn")
		assert.NotContains(t, props, "reviewedBy")
	})
}

const unavailableCapabilitiesHint = "Some capabilities, including the ability to apply ignores, are unavailable"

func renderHumanReadableFixture(t *testing.T, fixturePath string, mutate func(testapi.TestResult)) string {
	t.Helper()
	return renderHumanReadableFixtureWithConfig(t, fixturePath, nil, mutate)
}

func renderHumanReadableFixtureWithConfig(t *testing.T, fixturePath string, configure func(configuration.Configuration), mutate func(testapi.TestResult)) string {
	t.Helper()
	ri := runtimeinfo.New(runtimeinfo.WithName("snyk-cli"), runtimeinfo.WithVersion("1.1301.0"))
	lipgloss.SetColorProfile(termenv.Ascii)
	t.Cleanup(func() { lipgloss.SetColorProfile(termenv.Ascii) })

	fixtureBytes, err := os.ReadFile(fixturePath)
	require.NoError(t, err)
	results, err := ufm.NewSerializableTestResultFromBytes(fixtureBytes)
	require.NoError(t, err)
	require.NotEmpty(t, results)
	if mutate != nil {
		mutate(results[0])
	}

	config := configuration.NewWithOpts()
	config.Set(configuration.ORGANIZATION_SLUG, "My Org")
	if configure != nil {
		configure(config)
	}

	writer := &bytes.Buffer{}
	presenter := presenters.NewUfmRenderer(results, config, writer, presenters.UfmWithRuntimeInfo(ri))
	require.NoError(t, presenter.RenderTemplate(presenters.DefaultTemplateFilesUfm, presenters.DefaultMimeType))
	return writer.String()
}

func Test_UfmPresenter_HumanReadable_RecordedTargetId(t *testing.T) {
	const cliFixture = "testdata/ufm/testresult_cli.json"

	t.Run("recorded git target id suppresses hint when target directory does not exist", func(t *testing.T) {
		output := renderHumanReadableFixture(t, cliFixture, func(r testapi.TestResult) {
			r.SetMetadata(testapi.TestResultMetadataKeyTargetDirectory, "/does/not/exist/project")
			r.SetMetadata(testapi.TestResultMetadataKeyTargetId, "pkg:git/github.com/acme/project@0123456789abcdef?branch=main")
		})

		assert.NotContains(t, output, unavailableCapabilitiesHint)
	})

	t.Run("without recorded target id a nonexistent target directory still shows hint", func(t *testing.T) {
		output := renderHumanReadableFixture(t, cliFixture, func(r testapi.TestResult) {
			r.SetMetadata(testapi.TestResultMetadataKeyTargetDirectory, "/does/not/exist/project")
		})

		assert.Contains(t, output, unavailableCapabilitiesHint)
	})

	t.Run("remote repo url flag overrides a recorded filesystem id", func(t *testing.T) {
		output := renderHumanReadableFixtureWithConfig(t, cliFixture, func(config configuration.Configuration) {
			config.Set(target.RemoteRepoUrlFlagname, "https://github.com/acme/remote.git")
		}, func(r testapi.TestResult) {
			r.SetMetadata(testapi.TestResultMetadataKeyTargetId, "pkg:filesystem/aafc908c69bc6d8cc4715275f9c19fa3be69aebc/project")
		})

		assert.NotContains(t, output, unavailableCapabilitiesHint)
	})

	t.Run("recorded filesystem id without remote repo url flag still shows hint", func(t *testing.T) {
		output := renderHumanReadableFixture(t, cliFixture, func(r testapi.TestResult) {
			r.SetMetadata(testapi.TestResultMetadataKeyTargetId, "pkg:filesystem/aafc908c69bc6d8cc4715275f9c19fa3be69aebc/project")
		})

		assert.Contains(t, output, unavailableCapabilitiesHint)
	})

	t.Run("recorded filesystem target id alone shows hint without a target directory", func(t *testing.T) {
		output := renderHumanReadableFixture(t, cliFixture, func(r testapi.TestResult) {
			r.SetMetadata(testapi.TestResultMetadataKeyTargetId, "pkg:filesystem/aafc908c69bc6d8cc4715275f9c19fa3be69aebc/project")
		})

		assert.Contains(t, output, unavailableCapabilitiesHint)
	})

	t.Run("recorded filesystem target id shows hint inside a git checkout", func(t *testing.T) {
		checkout := presenters.NewGitCheckout(t)

		output := renderHumanReadableFixture(t, cliFixture, func(r testapi.TestResult) {
			r.SetMetadata(testapi.TestResultMetadataKeyTargetDirectory, checkout)
			r.SetMetadata(testapi.TestResultMetadataKeyTargetId, "pkg:filesystem/aafc908c69bc6d8cc4715275f9c19fa3be69aebc/project")
		})

		assert.Contains(t, output, unavailableCapabilitiesHint)
	})

	t.Run("output with recorded target id is independent of working directory", func(t *testing.T) {
		checkout := presenters.NewGitCheckout(t)
		fixturePath, err := filepath.Abs(cliFixture)
		require.NoError(t, err)

		mutate := func(r testapi.TestResult) {
			r.SetMetadata(testapi.TestResultMetadataKeyTargetDirectory, ".")
			r.SetMetadata(testapi.TestResultMetadataKeyTargetId, "pkg:filesystem/aafc908c69bc6d8cc4715275f9c19fa3be69aebc/project")
		}

		t.Chdir(checkout)
		fromCheckout := renderHumanReadableFixture(t, fixturePath, mutate)

		t.Chdir(t.TempDir())
		fromTempDir := renderHumanReadableFixture(t, fixturePath, mutate)

		assert.Contains(t, fromCheckout, unavailableCapabilitiesHint)
		assert.Equal(t, fromCheckout, fromTempDir)
	})
}

func Test_UfmPresenter_HumanReadable_ResultHeader(t *testing.T) {
	const multiProjectFixture = "testdata/ufm/multi_project.testresult.json"
	setInputDirectories := func(config configuration.Configuration) {
		config.Set(configuration.INPUT_DIRECTORY, []string{"first-input", "second-input"})
	}

	t.Run("names each result's own directory and target file", func(t *testing.T) {
		output := renderHumanReadableFixtureWithConfig(t, multiProjectFixture, setInputDirectories, func(r testapi.TestResult) {
			r.SetMetadata(testapi.TestResultMetadataKeyTargetDirectory, "other-project")
		})

		assert.Contains(t, output, "Testing other-project (dotnet/obj/project.assets.json) ...")
		assert.Contains(t, output, "Testing multi-project (ghost/package.json) ...")
	})

	t.Run("names the result's own directory without a target file", func(t *testing.T) {
		output := renderHumanReadableFixtureWithConfig(t, multiProjectFixture, setInputDirectories, func(r testapi.TestResult) {
			r.SetMetadata(testapi.TestResultMetadataKeyTargetDirectory, "other-project")
			r.SetMetadata("display-target-file", "")
		})

		assert.Contains(t, output, "Testing  (other-project) ...")
	})

	t.Run("falls back to the input directory when the result records none", func(t *testing.T) {
		output := renderHumanReadableFixtureWithConfig(t, "testdata/ufm/secrets.testresult.json", func(config configuration.Configuration) {
			config.Set(configuration.INPUT_DIRECTORY, "input-project")
		}, nil)

		assert.Contains(t, output, "Testing  (input-project) ...")
	})
}

// Test_UfmPresenter_SarifCodeAutomationDetailsID pins the Code automation ID
// to the shape local_finding.sarif.tmpl produces, since consumers use it to
// categorize SARIF uploads.
func Test_UfmPresenter_SarifCodeAutomationDetailsID(t *testing.T) {
	for _, projectName := range []string{"", "my-project"} {
		t.Run(projectName, func(t *testing.T) {
			config := configuration.NewWithOpts()
			config.Set("project-name", projectName)

			writer := &bytes.Buffer{}
			presenter := presenters.NewUfmRenderer(
				[]testapi.TestResult{sarifToUFM(t, "testdata/4-high-5-medium.json", nil)},
				config,
				writer,
			)
			require.NoError(t, presenter.RenderTemplate(presenters.ApplicationSarifTemplatesUfm, presenters.ApplicationSarifMimeType))

			var output map[string]interface{}
			require.NoError(t, json.Unmarshal(writer.Bytes(), &output))
			run := requireStringMap(t, requireInterfaceSlice(t, output["runs"])[0])
			id, ok := requireStringMap(t, run["automationDetails"])["id"].(string)
			require.True(t, ok)

			expectedPrefix := "Snyk/Code/"
			if projectName != "" {
				expectedPrefix += projectName + "/"
			}
			assert.Regexp(t, "^"+regexp.QuoteMeta(expectedPrefix)+automationIDTimestampRe.String(), id)
		})
	}
}
