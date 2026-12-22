package config_utils

import (
	"context"
	"net/http"

	"github.com/snyk/go-application-framework/internal/api"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

func AddFeatureFlagToConfig(engine workflow.Engine, configKey string, featureFlagName string) {
	config := engine.GetConfiguration()
	err := config.AddKeyDependency(configKey, configuration.ORGANIZATION)
	if err != nil {
		engine.GetLogger().Err(err).Msgf("Failed to add dependency for %s", configKey)
	}

	callback := func(c configuration.Configuration, existingValue any) (any, error) {
		if existingValue != nil {
			return existingValue, nil
		}

		httpClient := workflow.CreateNetworkAccessFromEngine(engine, c).GetHttpClient()
		value, err := GetFeatureFlagValue(featureFlagName, c, httpClient)
		logUnknownFeatureFlag(engine, featureFlagName, err)
		return value, err
	}

	config.AddDefaultValue(configKey, callback)
}

func logUnknownFeatureFlag(engine workflow.Engine, featureFlagName string, lookupErr error) {
	if lookupErr != nil {
		engine.GetLogger().Warn().Err(lookupErr).Msgf("Feature flag %s is unknown because its lookup failed", featureFlagName)
	}
}

func GetFeatureFlagValue(featureFlagName string, config configuration.Configuration, httpClient *http.Client) (bool, error) {
	url := config.GetString(configuration.API_URL)
	org := config.GetString(configuration.ORGANIZATION)
	apiClient := api.NewApi(url, httpClient)
	result, err := apiClient.GetFeatureFlag(context.Background(), featureFlagName, org)
	return result, err
}
