package app

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/snyk/go-application-framework/internal/api"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

// A registration of the wrong type fails the tenant lookup closed: it is reported, and no API client is built
// to fall back to the organization lookup.
func Test_TenantID_WrongTypeRegistrationFailsClosed(t *testing.T) {
	config := configuration.NewWithOpts()
	machinecredential.Register(config, "not a machine source")
	engine := workflow.NewWorkFlowEngine(config)
	noClient := func(string, *http.Client) api.ApiClient {
		t.Error("no API client may be built for a broken machine source registration")
		return nil
	}

	_, err := lookupTenantId(engine, config, noClient)

	assert.EqualError(t, err, "machine credential source is misconfigured")
}
