package ui_test

import (
	"errors"
	"io"
	"os"
	"sync"
	"testing"

	"github.com/snyk/error-catalog-golang-public/snyk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/ui"
)

func captureStdStreams(t *testing.T, fn func()) (stdout, stderr string) {
	t.Helper()

	origStdout := os.Stdout
	origStderr := os.Stderr

	outR, outW, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = outR.Close()
		if outW != nil {
			_ = outW.Close()
		}
	})

	errR, errW, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = errR.Close()
		if errW != nil {
			_ = errW.Close()
		}
	})

	os.Stdout = outW
	os.Stderr = errW
	t.Cleanup(func() {
		os.Stdout = origStdout
		os.Stderr = origStderr
	})

	var (
		outBytes, errBytes []byte
		outErr, errErr     error
		wg                 sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		outBytes, outErr = io.ReadAll(outR)
	}()
	go func() {
		defer wg.Done()
		errBytes, errErr = io.ReadAll(errR)
	}()

	func() {
		defer func() {
			os.Stdout = origStdout
			os.Stderr = origStderr
			if outW != nil {
				_ = outW.Close()
				outW = nil
			}
			if errW != nil {
				_ = errW.Close()
				errW = nil
			}
			wg.Wait()
		}()
		fn()
	}()

	require.NoError(t, outErr)
	require.NoError(t, errErr)

	return string(outBytes), string(errBytes)
}

func Test_DefaultUi_WritesErrorsToStderrAndOutputToStdout(t *testing.T) {
	stdout, stderr := captureStdStreams(t, func() {
		defaultUI := ui.DefaultUi()
		require.NoError(t, defaultUI.Output("regular output"))
		require.NoError(t, defaultUI.OutputError(errors.New("plain error")))
		require.NoError(t, defaultUI.OutputError(snyk.NewTooManyRequestsError("rate limited")))
	})

	assert.Equal(t, "regular output\n", stdout)
	assert.NotContains(t, stderr, "regular output")
	assert.Contains(t, stderr, "plain error")
	assert.Contains(t, stderr, "rate limited")
}
