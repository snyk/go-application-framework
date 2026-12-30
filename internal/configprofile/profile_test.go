package configprofile

import (
	"testing"

	"github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateName(t *testing.T) {
	codeInvalidName := cli.NewInvalidConfigProfileNameError("").ErrorCode

	for _, valid := range []string{"default", "work", "a_b-1", "com0", "com10", "lpt0", "console", "null"} {
		assert.NoError(t, ValidateName(valid), valid)
	}

	for _, invalid := range []string{"", "Work", "bad name", "../escape", "a/b", "..", "a.b"} {
		err := ValidateName(invalid)
		require.Error(t, err, invalid)
		var catalogErr snyk_errors.Error
		require.ErrorAs(t, err, &catalogErr)
		assert.Equal(t, codeInvalidName, catalogErr.ErrorCode)
		assert.Contains(t, catalogErr.Detail, "is invalid")
	}

	for _, reserved := range []string{"con", "prn", "aux", "nul", "com1", "com9", "lpt1", "lpt9"} {
		err := ValidateName(reserved)
		require.Error(t, err, reserved)
		var catalogErr snyk_errors.Error
		require.ErrorAs(t, err, &catalogErr)
		assert.Equal(t, codeInvalidName, catalogErr.ErrorCode)
		assert.Contains(t, catalogErr.Detail, "is reserved")
	}
}
