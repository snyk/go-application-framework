//go:build unix

package machinesourcetest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failRecorder records Fatalf instead of stopping the test, so the failure branch of SocketPath can be asserted.
type failRecorder struct {
	testing.TB
	failed []string
}

func (r *failRecorder) Helper() {}

func (r *failRecorder) Fatalf(format string, args ...any) {
	r.failed = append(r.failed, fmt.Sprintf(format, args...))
}

func TestShortDir_IsUnderTmpAndIgnoresTMPDIR(t *testing.T) {
	t.Setenv("TMPDIR", strings.Repeat("x", 150))

	dir := ShortDir(t)

	assert.True(t, strings.HasPrefix(dir, "/tmp/"), "got %s", dir)
	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.True(t, info.IsDir())
}

func TestSocketPath_ReturnsTheJoinedPathWhenShort(t *testing.T) {
	rec := &failRecorder{TB: t}

	path := SocketPath(rec, "/tmp/sg123", "signing.sock")

	assert.Equal(t, filepath.Join("/tmp/sg123", "signing.sock"), path)
	assert.Empty(t, rec.failed)
}

func TestSocketPath_FailsWhenThePathIsLongerThan100Bytes(t *testing.T) {
	rec := &failRecorder{TB: t}
	dir := "/tmp/" + strings.Repeat("d", 95)

	SocketPath(rec, dir, "signing.sock")

	require.Len(t, rec.failed, 1)
	assert.Contains(t, rec.failed[0], "socket path is")
	assert.Contains(t, rec.failed[0], "want at most 100")
}
