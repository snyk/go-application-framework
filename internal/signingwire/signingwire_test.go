package signingwire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFrame_RoundTrip(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, WriteFrame(&buf, []byte(`{"v":1}`)))

	assert.Equal(t, []byte{0, 0, 0, 7}, buf.Bytes()[:4], "the length is big-endian")
	payload, err := ReadFrame(&buf)
	require.NoError(t, err)
	assert.Equal(t, `{"v":1}`, string(payload))
}

func TestFrame_OversizeIsRejectedBeforePayloadIsRead(t *testing.T) {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], MaxFrameBytes+1)

	_, err := ReadFrame(bytes.NewReader(header[:]))

	assert.ErrorIs(t, err, ErrFrameTooLarge)
}

func TestFrame_WriteRejectsOversizePayload(t *testing.T) {
	err := WriteFrame(&bytes.Buffer{}, make([]byte, MaxFrameBytes+1))

	assert.ErrorIs(t, err, ErrFrameTooLarge)
}

func TestUnavailable_MatchesSentinel(t *testing.T) {
	err := error(&UnavailableError{Reason: "socket not reachable"})

	assert.True(t, errors.Is(err, ErrUnavailable))
	assert.False(t, errors.Is(&FailureError{Code: CodeDenied}, ErrUnavailable), "an answered error is not unavailable")
}

// The production paths are written by enrolment tooling onto fleets. A change to any of them is a change
// to the frozen contract, so the test pins the exact strings. The socket differs per OS; the marker and the
// key file are the same on Linux and macOS. Platforms without a signing service pin the empty string.
func TestProductionPaths_ArePinned(t *testing.T) {
	locations, err := Resolve("")
	require.NoError(t, err)
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		assert.Empty(t, locations.Socket)
		assert.Empty(t, locations.Marker)
		assert.Empty(t, locations.Key)
		return
	}
	wantSocket := map[string]string{
		"linux":  "/run/snyk/signing.v1.sock",
		"darwin": "/var/run/snyk/signing.v1.sock",
	}[runtime.GOOS]
	assert.Equal(t, wantSocket, locations.Socket)
	assert.Equal(t, "/etc/snyk/managed", locations.Marker)
	assert.Equal(t, "/etc/snyk/signing/key.json", locations.Key)
}

// A Unix socket address holds the path in sockaddr_un.sun_path: 104 bytes on macOS, 108 on Linux. The test
// keeps the path under the smaller limit on both, with the terminating NUL counted.
func TestSocketPath_FitsTheSmallerSockaddrLimit(t *testing.T) {
	locations, err := Resolve("")
	require.NoError(t, err)
	assert.Less(t, len(locations.Socket), 104)
}
