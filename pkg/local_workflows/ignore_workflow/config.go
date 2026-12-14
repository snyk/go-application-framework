package ignore_workflow

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/snyk/error-catalog-golang-public/cli"

	"github.com/snyk/go-application-framework/internal/api"
	policyApi "github.com/snyk/go-application-framework/internal/api/policy/2024-10-15"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/local_workflows/local_models"
	"github.com/snyk/go-application-framework/pkg/ui"
	"github.com/snyk/go-application-framework/pkg/utils/git"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

func addCreateIgnoreDefaultConfigurationValues(invocationCtx workflow.InvocationContext) {
	config := invocationCtx.GetConfiguration()

	config.AddDefaultValue(RemoteRepoUrlKey, func(_ configuration.Configuration, existingValue interface{}) (interface{}, error) {
		return remoteRepoUrlDefaultFunc(existingValue, config)
	})

	config.AddDefaultValue(IgnoreTypeKey, func(_ configuration.Configuration, existingValue interface{}) (interface{}, error) {
		isSet := config.IsSet(IgnoreTypeKey)
		return defaultFuncWithValidator(existingValue, isSet, isValidIgnoreType)
	})

	config.AddDefaultValue(ExpirationKey, func(_ configuration.Configuration, existingValue interface{}) (interface{}, error) {
		isSet := config.IsSet(ExpirationKey)
		return defaultFuncWithValidator(existingValue, isSet, func(input string) error {
			return isValidExpirationDate(input, isExpirationRequired(config.GetString(FindingsIdKey), config.GetString(IgnoreTypeKey)))
		})
	})

	config.AddDefaultValue(FindingsIdKey, func(_ configuration.Configuration, existingValue interface{}) (interface{}, error) {
		isSet := config.IsSet(FindingsIdKey)
		return defaultFuncWithValidator(existingValue, isSet, isValidFindingsId)
	})

	config.AddDefaultValue(ReasonKey, func(_ configuration.Configuration, existingValue interface{}) (interface{}, error) {
		isSet := config.IsSet(ReasonKey)
		return defaultFuncWithValidator(existingValue, isSet, isValidReason)
	})
}

func getOrgIgnoreApprovalEnabled(engine workflow.Engine) configuration.DefaultValueFunction {
	config := engine.GetConfiguration()
	err := config.AddKeyDependency(ConfigIgnoreApprovalEnabled, configuration.ORGANIZATION)
	if err != nil {
		engine.GetLogger().Err(err).Msg("Failed to add dependency for ConfigIgnoreApprovalEnabled")
	}

	return func(c configuration.Configuration, existingValue interface{}) (interface{}, error) {
		if existingValue != nil {
			return existingValue, nil
		}

		org := c.GetString(configuration.ORGANIZATION)
		client := workflow.CreateNetworkAccessFromEngine(engine, c).GetHttpClient()
		url := c.GetString(configuration.API_URL)

		apiClient := api.NewApi(url, client)

		settings, err := apiClient.GetOrgSettings(context.Background(), org)
		if err != nil {
			engine.GetLogger().Err(err).Msg("Failed to access settings.")
			return nil, err
		}

		if settings.Ignores != nil && settings.Ignores.ApprovalWorkflowEnabled {
			return true, nil
		}

		return false, nil
	}
}

func remoteRepoUrlDefaultFunc(existingValue interface{}, config configuration.Configuration) (interface{}, error) {
	if existingValue != nil && existingValue != "" {
		return existingValue, nil
	}

	isInteractive := config.GetBool(InteractiveKey)

	repoUrl, err := git.RepoUrlFromDir(config.GetString(configuration.INPUT_DIRECTORY))
	if err != nil && isInteractive {
		return "", nil
	} else if err != nil {
		return "", err
	}

	return repoUrl, nil
}

func stripSchemeUrlCredentials(repoUrl string) string {
	// Gated on "://" so SCP-style remotes (git@host:org/repo.git) keep their user, which NormalizeGitURL needs to recognize them.
	if strings.Contains(repoUrl, "://") {
		return git.StripGitCredentials(repoUrl)
	}
	return repoUrl
}

func defaultFuncWithValidator(existingValue interface{}, isFlagSet bool, validatorFunc func(string) error) (interface{}, error) {
	if isFlagSet {
		value, ok := existingValue.(string)
		if !ok {
			return "", cli.NewValidationFailureError("Value must be a string. Ensure the provided value is a string.")
		}

		err := validatorFunc(value)
		if err != nil {
			return "", err
		}
		return existingValue, nil
	}

	return "", nil
}

func promptIfEmpty(value string, userInterface ui.UserInterface, promptHelp string, prompt string, validator func(string) error) (string, error) {
	if value != "" {
		return value, nil
	}

	helperText := "<p class='prompt-help'>" + promptHelp + "</p>"
	err := userInterface.Output(helperText)
	if err != nil {
		return "", err
	}

	input, err := userInterface.Input(prompt)
	if err != nil {
		return "", err
	}

	err = validator(input)
	if err != nil {
		return "", err
	}

	return input, nil
}

// promptForExpiration prompts for the expiration date if it is empty. When the date is required, the prompt does not
// offer to leave it empty, and an empty answer asks again.
func promptForExpiration(expiration string, required bool, userInterface ui.UserInterface) (string, error) {
	if !required {
		return promptIfEmpty(expiration, userInterface, expirationPromptHelp, expirationDescription, isValidInteractiveExpiration)
	}

	for expiration == "" {
		var err error
		expiration, err = promptIfEmpty(expiration, userInterface, requiredExpirationPromptHelp, expirationDescription, isValidRequiredInteractiveExpiration)
		if err != nil {
			return "", err
		}
	}
	return expiration, nil
}

// isExpirationRequired reports whether an ignore needs an expiration date. policy-service refuses a temporary ignore of
// an Open Source issue without one, since nothing else would end it.
func isExpirationRequired(findingsId string, ignoreType string) bool {
	return isOpenSourceIssueId(findingsId) && ignoreType == string(policyApi.TemporaryIgnore)
}

// checkExpirationGiven refuses an ignore that never expires when it needs an expiration date.
func checkExpirationGiven(expiration string, findingsId string, ignoreType string) error {
	if expiration == local_models.DefaultSuppressionExpiration && isExpirationRequired(findingsId, ignoreType) {
		return cli.NewValidationFailureError("A temporary ignore of an Open Source issue needs an expiration date. Provide it using the --expiration flag. The date format is YYYY-MM-DD.")
	}
	return nil
}

func isValidIgnoreType(input string) error {
	ignoreTypeMapped := policyApi.PolicyActionIgnoreDataIgnoreType(input)
	validIgnoreType := ignoreTypeMapped == policyApi.TemporaryIgnore || ignoreTypeMapped == policyApi.WontFix || ignoreTypeMapped == policyApi.NotVulnerable
	if !validIgnoreType {
		errMsg := fmt.Sprintf("Invalid ignore type: '%s'. Valid types are: %s, %s, or %s.",
			input,
			policyApi.NotVulnerable, policyApi.WontFix, policyApi.TemporaryIgnore)
		return cli.NewValidationFailureError(errMsg)
	}
	return nil
}

// isValidFindingsId accepts a Snyk Code finding ID (a UUID) or a Snyk Open Source issue ID, so that no other ID is ever
// sent as a Snyk Code finding ID.
func isValidFindingsId(input string) error {
	if _, err := uuid.Parse(input); err != nil && !isOpenSourceIssueId(input) {
		return cli.NewValidationFailureError("--finding-id must be a Snyk Code finding ID (a UUID) or a Snyk Open Source issue ID (starting with SNYK-, snyk:lic: or npm:).")
	}
	return nil
}

// isOpenSourceIssueId reports whether id has the format of a Snyk Open Source issue ID, in any letter case: one of the
// prefixes followed by at least one character.
func isOpenSourceIssueId(id string) bool {
	lowerId := strings.ToLower(id)
	for _, prefix := range []string{"snyk-", "snyk:lic:", "npm:"} {
		if rest, found := strings.CutPrefix(lowerId, prefix); found && rest != "" {
			return true
		}
	}
	return false
}

func isValidReason(input string) error {
	// a reason of only whitespace is no reason, and policy-service refuses it when the organization requires a reason
	if strings.TrimSpace(input) == "" {
		return cli.NewValidationFailureError("The ignore reason cannot be empty. Provide a justification for ignoring this finding.")
	}
	return nil
}

// invalidRequiredExpirationMessage is the message for an invalid date when the ignore needs one, so it does not suggest
// 'never'.
const invalidRequiredExpirationMessage = "Invalid expiration date format: '%s'. Use YYYY-MM-DD format."

// isValidExpirationDate validates the --expiration flag. When the ignore needs an expiration date, the messages do not
// suggest 'never', which is refused later.
func isValidExpirationDate(input string, required bool) error {
	if input == "" {
		if required {
			return cli.NewValidationFailureError("The expiration date cannot be empty. Use YYYY-MM-DD format.")
		}
		return cli.NewValidationFailureError("The expiriration date cannot be empty. Use YYYY-MM-DD format or use 'never' for no expiration.")
	}

	if input == local_models.DefaultSuppressionExpiration {
		return nil
	}

	_, parseErr := time.Parse(time.DateOnly, input)
	if parseErr != nil {
		if required {
			return cli.NewValidationFailureError(fmt.Sprintf(invalidRequiredExpirationMessage, input))
		}
		return cli.NewValidationFailureError(fmt.Sprintf("Invalid expiration date format: '%s'. Use YYYY-MM-DD format or use 'never' for no expiration.", input))
	}
	return nil
}

// isValidRequiredInteractiveExpiration accepts only a date. An empty answer is not refused, so that promptForExpiration
// asks again.
func isValidRequiredInteractiveExpiration(input string) error {
	if input == "" {
		return nil
	}

	if _, parseErr := time.Parse(time.DateOnly, input); parseErr != nil {
		return cli.NewValidationFailureError(fmt.Sprintf(invalidRequiredExpirationMessage, input))
	}
	return nil
}

func isValidInteractiveExpiration(input string) error {
	// in interactive mode an empty user prompt means no expiration date
	if input == "" {
		return nil
	}

	_, parseErr := time.Parse(time.DateOnly, input)
	if parseErr != nil {
		return cli.NewValidationFailureError(fmt.Sprintf("Invalid expiration date format: '%s'. Use YYYY-MM-DD format or leave empty for no expiration.", input))
	}

	return nil
}

func isValidRepoUrl(input string) error {
	if strings.TrimSpace(input) == "" {
		return cli.NewValidationFailureError("The repository URL cannot be empty. Provide the URL for the remote repository.")
	}
	return nil
}
