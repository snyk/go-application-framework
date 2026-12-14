//go:build linux || darwin

package signingd

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/internal/machinesourcetest"
)

// The daemon runs as the owner of the marker and of the key file. Those owners are the test user, and the
// "other" uid is one more than it, which needs no root to model.
func testUID() uint32 { return uint32(os.Geteuid()) }

func writeFileMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	_ = os.Remove(path)
	require.NoError(t, os.WriteFile(path, []byte("x"), mode))
	require.NoError(t, os.Chmod(path, mode))
}

func TestCheckMarkerOwner_DaemonMustRunAsTheMarkerOwner(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "managed")
	writeFileMode(t, marker, 0o600)

	assert.NoError(t, checkMarkerOwner(marker, testUID()))
	assert.Error(t, checkMarkerOwner(marker, testUID()+1), "a daemon under another uid must refuse to start")
	assert.Error(t, checkMarkerOwner(filepath.Join(t.TempDir(), "absent"), testUID()), "no marker, no daemon")
}

func TestCheckKeyFile_NeedsModeZeroSixHundredOwnedByTheDaemon(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key.json")

	writeFileMode(t, key, 0o600)
	assert.NoError(t, checkKeyFile(key, testUID()))

	writeFileMode(t, key, 0o644)
	assert.Error(t, checkKeyFile(key, testUID()), "a readable key file must refuse to start")

	writeFileMode(t, key, 0o400)
	assert.Error(t, checkKeyFile(key, testUID()), "the mode must be exactly 0600")

	writeFileMode(t, key, 0o600)
	assert.Error(t, checkKeyFile(key, testUID()+1), "a key file owned by another uid must refuse to start")

	assert.Error(t, checkKeyFile(filepath.Join(t.TempDir(), "absent.json"), testUID()))
}

func TestFileStore_RefusesAKeyFileWithAWiderMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	writeFileMode(t, path, 0o640)

	_, _, err := NewFileStore(path, testUID()).Load(t.Context())

	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotEnrolled, "a present key file with a bad mode is an error, not not_enrolled")
}

func TestFileStore_LoadsAValidKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	key := machinesourcetest.NewKey(t)
	keyPEM, err := machineenrollment.EncodeKeyPEM(key)
	require.NoError(t, err)
	data, err := json.Marshal(map[string]any{
		"version": 1, "client_id": "client-1", "token_urls": []string{allowedAudience}, "private_key_pem": string(keyPEM),
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	require.NoError(t, os.Chmod(path, 0o600))

	credential, audiences, err := NewFileStore(path, testUID()).Load(t.Context())

	require.NoError(t, err)
	assert.Equal(t, "client-1", credential.ClientID)
	assert.NotNil(t, credential.Key)
	assert.Equal(t, []string{allowedAudience}, audiences)
}

// The key file is an envelope: fields the daemon does not know are ignored, as they were before the key file
// shared its credential fields with the stored format. Characterization test: it pins behavior the envelope must keep.
func TestFileStore_IgnoresUnknownKeyFileFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	key := machinesourcetest.NewKey(t)
	keyPEM, err := machineenrollment.EncodeKeyPEM(key)
	require.NoError(t, err)
	data, err := json.Marshal(map[string]any{
		"version": 1, "client_id": "client-1", "token_urls": []string{allowedAudience}, "private_key_pem": string(keyPEM),
		"note": "ignored",
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	require.NoError(t, os.Chmod(path, 0o600))

	credential, audiences, err := NewFileStore(path, testUID()).Load(t.Context())

	require.NoError(t, err)
	assert.Equal(t, "client-1", credential.ClientID)
	assert.Equal(t, []string{allowedAudience}, audiences)
}

func TestListen_CreatesAMissingSocketDirectoryWithMode0755(t *testing.T) {
	// A restrictive umask would give 0700 without the explicit chmod, so the test sets one.
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	dir := filepath.Join(machinesourcetest.ShortDir(t), "run")
	socket := machinesourcetest.SocketPath(t, dir, "signing.sock")

	listener, err := Listen(socket, testUID())
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()

	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm(), "the umask must not change the directory mode")
}

func TestListen_RefusesAnExistingSocketDirectoryThatIsGroupOrWorldWritable(t *testing.T) {
	for _, mode := range []os.FileMode{0o770, 0o777} {
		dir := filepath.Join(machinesourcetest.ShortDir(t), "run")
		require.NoError(t, os.Mkdir(dir, 0o700))
		require.NoError(t, os.Chmod(dir, mode))

		listener, err := Listen(machinesourcetest.SocketPath(t, dir, "signing.sock"), testUID())

		assert.Error(t, err, "mode %o must be refused", mode)
		assert.Nil(t, listener)
	}
}

func TestListen_RefusesAnExistingSocketDirectoryNotOwnedByTheDaemon(t *testing.T) {
	dir := filepath.Join(machinesourcetest.ShortDir(t), "run")
	require.NoError(t, os.Mkdir(dir, 0o755))

	listener, err := Listen(machinesourcetest.SocketPath(t, dir, "signing.sock"), testUID()+1)

	assert.Error(t, err)
	assert.Nil(t, listener)
}

// A socket left by an earlier run is replaced; the file is only removed if the daemon owns it.
func TestListen_ReplacesAStaleSocketOwnedByTheDaemon(t *testing.T) {
	dir := filepath.Join(machinesourcetest.ShortDir(t), "run")
	require.NoError(t, os.Mkdir(dir, 0o755))
	socket := machinesourcetest.SocketPath(t, dir, "signing.sock")
	makeStaleSocket(t, socket)

	listener, err := Listen(socket, testUID())

	require.NoError(t, err)
	require.NoError(t, listener.Close())
}

func TestListen_RefusesAStaleSocketOwnedByAnotherUID(t *testing.T) {
	dir := filepath.Join(machinesourcetest.ShortDir(t), "run")
	require.NoError(t, os.Mkdir(dir, 0o755))
	socket := machinesourcetest.SocketPath(t, dir, "signing.sock")
	makeStaleSocket(t, socket)

	listener, err := Listen(socket, testUID()+1)

	assert.Error(t, err)
	assert.Nil(t, listener)
	_, statErr := os.Lstat(socket)
	assert.NoError(t, statErr, "a socket the daemon does not own must not be removed")
}

func TestListen_RefusesARegularFileAtTheSocketPath(t *testing.T) {
	dir := filepath.Join(machinesourcetest.ShortDir(t), "run")
	require.NoError(t, os.Mkdir(dir, 0o755))
	socket := machinesourcetest.SocketPath(t, dir, "signing.sock")
	require.NoError(t, os.WriteFile(socket, nil, 0o600))

	_, err := Listen(socket, testUID())

	assert.Error(t, err)
}

// makeStaleSocket leaves a socket file behind, as a daemon that was killed would.
func makeStaleSocket(t *testing.T, path string) {
	t.Helper()
	listener, err := net.Listen("unix", path)
	require.NoError(t, err)
	unixListener, ok := listener.(*net.UnixListener)
	require.True(t, ok, "net.Listen(\"unix\") returns a *net.UnixListener")
	unixListener.SetUnlinkOnClose(false)
	require.NoError(t, listener.Close())
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.Equal(t, os.ModeSocket, info.Mode().Type())
}

func TestCheckKeyFile_RefusesSpecialModeBitsOnTheKeyFile(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key.json")
	writeFileMode(t, key, 0o600)
	require.NoError(t, os.Chmod(key, 0o600|os.ModeSetuid))

	assert.Error(t, checkKeyFile(key, testUID()), "a setuid key file must refuse to start")
}

func TestListen_RefusesWhenAnotherDaemonIsListeningOnTheSocket(t *testing.T) {
	dir := filepath.Join(machinesourcetest.ShortDir(t), "run")
	require.NoError(t, os.Mkdir(dir, 0o755))
	socket := machinesourcetest.SocketPath(t, dir, "signing.sock")
	live, err := net.Listen("unix", socket)
	require.NoError(t, err)
	defer func() { _ = live.Close() }()

	listener, err := Listen(socket, testUID())

	assert.Error(t, err)
	assert.Nil(t, listener)
	_, statErr := os.Lstat(socket)
	assert.NoError(t, statErr, "the live daemon's socket must not be removed")
}

func TestValidateTokenURLs_OnlyAbsoluteHTTPSWithoutWhitespace(t *testing.T) {
	assert.NoError(t, validateTokenURLs([]string{"https://api.example.test/oauth2/token"}))
	assert.NoError(t, validateTokenURLs(nil), "an empty allowlist is valid and denies everything")
	assert.Error(t, validateTokenURLs([]string{"http://api.example.test/oauth2/token"}))
	assert.Error(t, validateTokenURLs([]string{"/oauth2/token"}))
	assert.Error(t, validateTokenURLs([]string{"https://api.example.test/oauth2/token "}))
	assert.Error(t, validateTokenURLs([]string{"https://api.example.test/\x7f"}))
}

// A symbolic link at the key path is refused, and the file it points to is not used: the key file is the
// regular file at the path itself.
func TestFileStore_RefusesASymbolicLinkAtTheKeyPath(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.json")
	key := machinesourcetest.NewKey(t)
	keyPEM, err := machineenrollment.EncodeKeyPEM(key)
	require.NoError(t, err)
	data, err := json.Marshal(map[string]any{
		"version": 1, "client_id": "client-1", "token_urls": []string{allowedAudience}, "private_key_pem": string(keyPEM),
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(target, data, 0o600))
	link := filepath.Join(dir, "key.json")
	require.NoError(t, os.Symlink(target, link))

	_, _, err = NewFileStore(link, testUID()).Load(t.Context())

	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotEnrolled)
}

// ownedInfo is a stat record whose owner is chosen by the test. The owner of a directory that the test cannot
// chown, such as root's, is the only way to model it without root.
type ownedInfo struct {
	fs.FileInfo
	uid uint32
}

func (o ownedInfo) Sys() any { return &syscall.Stat_t{Uid: o.uid} }

func TestCheckKeyDir_OwnerIsTheDaemonOrRootAndNotWritableByOthers(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key.json")
	setMode := func(mode os.FileMode) {
		t.Helper()
		require.NoError(t, os.Chmod(dir, mode))
	}

	setMode(0o700)
	assert.NoError(t, checkKeyDir(keyPath, testUID()), "owned by the daemon, mode 0700")
	setMode(0o755)
	assert.NoError(t, checkKeyDir(keyPath, testUID()), "owned by the daemon, mode 0755")
	setMode(0o775)
	assert.Error(t, checkKeyDir(keyPath, testUID()), "group writable must refuse to start")
	setMode(0o777)
	assert.Error(t, checkKeyDir(keyPath, testUID()), "world writable must refuse to start")
	setMode(0o755)
	assert.Error(t, checkKeyDir(keyPath, testUID()+1), "owned by another uid must refuse to start")
	assert.Error(t, checkKeyDir(filepath.Join(dir, "absent", "key.json"), testUID()), "a missing key directory must refuse to start")

	info, err := os.Lstat(dir)
	require.NoError(t, err)
	assert.NoError(t, checkKeyDirInfo(ownedInfo{FileInfo: info, uid: 0}, testUID()), "owned by root is trusted")
	assert.NoError(t, checkKeyDirInfo(ownedInfo{FileInfo: info, uid: testUID()}, testUID()))
	assert.Error(t, checkKeyDirInfo(ownedInfo{FileInfo: info, uid: testUID() + 1}, testUID()))
	assert.Error(t, checkKeyDirInfo(info, testUID()+1), "a record with a real owner the daemon does not own")
}

func TestCheckStartup_RefusesAKeyFileWithAnInvalidClientID(t *testing.T) {
	for name, clientID := range map[string]string{
		"space":     "client one",
		"control":   "client\x01",
		"non-ascii": "klient-é",
		"too long":  strings.Repeat("c", 257),
		"empty":     "",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "managed")
			writeFileMode(t, marker, 0o600)
			key := filepath.Join(dir, "key.json")
			writeKeyFileWithClientID(t, key, clientID)

			err := CheckStartup(t.Context(), marker, key, testUID())

			require.Error(t, err)
			assert.Contains(t, err.Error(), "client id is not valid")
		})
	}
}

func TestCheckStartup_AcceptsAKeyFileThatLoads(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "managed")
	writeFileMode(t, marker, 0o600)
	key := filepath.Join(dir, "key.json")
	writeKeyFileWithClientID(t, key, "client-1")

	assert.NoError(t, CheckStartup(t.Context(), marker, key, testUID()))
}

// writeKeyFileWithClientID writes a key file that differs from a valid one only in its client id.
func writeKeyFileWithClientID(t *testing.T, path, clientID string) {
	t.Helper()
	key := machinesourcetest.NewKey(t)
	keyPEM, err := machineenrollment.EncodeKeyPEM(key)
	require.NoError(t, err)
	data, err := json.Marshal(map[string]any{
		"version": 1, "client_id": clientID, "token_urls": []string{allowedAudience}, "private_key_pem": string(keyPEM),
	})
	require.NoError(t, err)
	writeFileMode(t, path, 0o600)
	require.NoError(t, os.WriteFile(path, data, 0o600))
}

func TestFileStore_RefusesAClientIDOutsideThePredicate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	writeKeyFileWithClientID(t, path, "client one")

	_, _, err := NewFileStore(path, testUID()).Load(t.Context())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "client id is not valid")
}

func writeValidKeyFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key.json")
	keyPEM, err := machineenrollment.EncodeKeyPEM(machinesourcetest.NewKey(t))
	require.NoError(t, err)
	data, err := json.Marshal(map[string]any{
		"version": 1, "client_id": "client-1", "token_urls": []string{allowedAudience}, "private_key_pem": string(keyPEM),
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	require.NoError(t, os.Chmod(path, 0o600))
	return path
}

// A read that does not return must not hold Load once the context is done, and the descriptor must still be
// closed when the read finally returns.
func TestFileStore_LoadReturnsWhenTheContextEndsDuringARead(t *testing.T) {
	store := NewFileStore(writeValidKeyFile(t), testUID())
	opened := make(chan *os.File, 1)
	release := make(chan struct{})
	store.read = func(handle *os.File) ([]byte, error) {
		opened <- handle
		<-release
		return nil, errors.New("read abandoned")
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, _, err := store.Load(ctx)
		done <- err
	}()
	handle := <-opened

	cancel()

	select {
	case err := <-done:
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrNotEnrolled)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "Load did not return after its context ended")
	}
	close(release)
	require.Eventually(t, func() bool {
		_, err := handle.Stat()
		return errors.Is(err, os.ErrClosed)
	}, 2*time.Second, time.Millisecond, "the key file descriptor must be closed once the read returns")
}

func TestFileStore_LoadWithAnEndedContextDoesNotRead(t *testing.T) {
	store := NewFileStore(writeValidKeyFile(t), testUID())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, _, err := store.Load(ctx)

	require.Error(t, err)
}
