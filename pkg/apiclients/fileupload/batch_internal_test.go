package fileupload

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_createUploadFile_ReadAfterBatching(t *testing.T) {
	setup := func(t *testing.T) (dir, path string, reader io.Reader) {
		t.Helper()
		dir = t.TempDir()
		path = filepath.Join(dir, "a.txt")
		require.NoError(t, os.WriteFile(path, []byte("original"), 0o600))

		file, skipped := createUploadFile(dir, path, identity, nil, false)
		require.Nil(t, skipped)
		return dir, path, file.Reader
	}

	t.Run("a symlink swapped in after batching is not followed", func(t *testing.T) {
		dir, path, reader := setup(t)
		secret := filepath.Join(dir, "secret")
		require.NoError(t, os.WriteFile(secret, []byte("secret"), 0o600))
		require.NoError(t, os.Remove(path))
		require.NoError(t, os.Symlink(secret, path))

		content, err := io.ReadAll(reader)

		var specialErr *SpecialFileError
		require.ErrorAs(t, err, &specialErr)
		assert.Equal(t, "a.txt", specialErr.FilePath)
		assert.NotZero(t, specialErr.Mode&os.ModeSymlink)
		assert.Empty(t, content)
	})

	t.Run("a file replaced by an atomic rename is read", func(t *testing.T) {
		dir, path, reader := setup(t)
		replacement := filepath.Join(dir, "a.txt.tmp")
		require.NoError(t, os.WriteFile(replacement, []byte("saved"), 0o600))
		require.NoError(t, os.Rename(replacement, path))

		content, err := io.ReadAll(reader)
		require.NoError(t, err)
		assert.Equal(t, "saved", string(content))
	})
}

func Test_openChecked(t *testing.T) {
	t.Run("rejects a file whose identity changed since it was stat-ed", func(t *testing.T) {
		dir := t.TempDir()
		original := filepath.Join(dir, "a.txt")
		replacement := filepath.Join(dir, "b.txt")
		require.NoError(t, os.WriteFile(original, []byte("original"), 0o600))
		require.NoError(t, os.WriteFile(replacement, []byte("replacement"), 0o600))

		expected, err := os.Lstat(original)
		require.NoError(t, err)

		file, info, err := openChecked(replacement, "a.txt", expected)

		assert.Nil(t, file)
		assert.Nil(t, info)
		var accessErr *FileAccessError
		require.ErrorAs(t, err, &accessErr)
		assert.Equal(t, "a.txt", accessErr.FilePath)
		assert.ErrorIs(t, err, errFileChanged)
	})
}

func Test_createUploadFile_WithTranscoder(t *testing.T) {
	t.Run("transcodes once and serves the transcoded bytes without re-reading", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "a.txt")
		require.NoError(t, os.WriteFile(path, []byte("hello"), 0o600))

		var calls int
		transcode := func(content []byte) ([]byte, error) {
			calls++
			return append(bytes.ToUpper(content), '!'), nil
		}

		file, skipped := createUploadFile(dir, path, identity, transcode, false)
		require.Nil(t, skipped)
		assert.Equal(t, int64(len("HELLO!")), file.Size)
		assert.Equal(t, 1, calls)

		require.NoError(t, os.Remove(path))

		content, err := io.ReadAll(file.Reader)
		require.NoError(t, err)
		assert.Equal(t, "HELLO!", string(content))
		assert.Equal(t, 1, calls)
	})
}
