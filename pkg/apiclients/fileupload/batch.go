package fileupload

import (
	"bytes"
	"errors"
	"io"
	"iter"
	"os"

	"github.com/rs/zerolog"
	"github.com/snyk/go-application-framework/internal/api/fileupload/uploadrevision"
	"github.com/snyk/go-application-framework/pkg/utils"
)

// uploadBatch manages a batch of files for upload.
type uploadBatch struct {
	files       []uploadrevision.UploadFile
	currentSize int64
	limits      uploadrevision.Limits
}

func newUploadBatch(limits uploadrevision.Limits) *uploadBatch {
	return &uploadBatch{
		files:  make([]uploadrevision.UploadFile, 0, limits.FileCountLimit),
		limits: limits,
	}
}

func (b *uploadBatch) addFile(file uploadrevision.UploadFile) {
	b.files = append(b.files, file)
	b.currentSize += file.Size
}

func (b *uploadBatch) wouldExceedLimits(fileSize int64) bool {
	wouldExceedCount := len(b.files) >= b.limits.FileCountLimit
	wouldExceedSize := b.currentSize+fileSize > b.limits.TotalPayloadSizeLimit
	return wouldExceedCount || wouldExceedSize
}

func (b *uploadBatch) isEmpty() bool {
	return len(b.files) == 0
}

type batchingResult struct {
	batch        *uploadBatch
	skippedFiles []SkippedFile
}

var errFileChanged = errors.New("file changed while it was opened")

func statPath(path string, followSymlinks bool) (os.FileInfo, error) {
	if followSymlinks {
		return os.Stat(path)
	}
	return os.Lstat(path)
}

func openChecked(path, name string, expected os.FileInfo) (*os.File, os.FileInfo, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, uploadrevision.NewFileAccessError(name, err)
	}

	// The opened file must be the one checked by statPath (Lstat by default, Stat when following symlinks),
	// so a replacement between the stat and the open is rejected.
	opened, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, uploadrevision.NewFileAccessError(name, err)
	}
	if !os.SameFile(expected, opened) {
		file.Close()
		return nil, nil, uploadrevision.NewFileAccessError(name, errFileChanged)
	}

	return file, opened, nil
}

func openAndReadChecked(path, name string, expected os.FileInfo) ([]byte, error) {
	file, _, err := openChecked(path, name, expected)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	content, err := io.ReadAll(file)
	if err != nil {
		return nil, uploadrevision.NewFileAccessError(name, err)
	}

	return content, nil
}

// checkReadable confirms the file can be opened, so that an unreadable file is skipped during
// batching rather than failing the whole batch when it is streamed.
func checkReadable(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}

	return file.Close()
}

// lazyFileReader reads a regular file the first time it is read, so that a batched file holds
// neither its content nor a file descriptor until it is streamed.
//
// Because the file is opened when the batch is streamed, long after batching, the type is
// re-checked with statPath (Lstat by default, Stat when following symlinks) before opening
// (opening a swapped-in named pipe would block). Comparing against that fresh stat rather than
// the batching-time stat keeps atomic-rename saves working.
type lazyFileReader struct {
	path           string
	name           string
	followSymlinks bool
	content        *bytes.Reader
}

func (r *lazyFileReader) Read(p []byte) (int, error) {
	if r.content == nil {
		current, err := statPath(r.path, r.followSymlinks)
		if err != nil {
			return 0, err
		}
		if !current.Mode().IsRegular() {
			return 0, uploadrevision.NewSpecialFileError(r.name, current.Mode())
		}

		content, err := openAndReadChecked(r.path, r.name, current)
		if err != nil {
			return 0, err
		}
		r.content = bytes.NewReader(content)
	}

	return r.content.Read(p)
}

// createUploadFile turns a filesystem path into the file to upload, or reports why it cannot be
// uploaded. When a transcoder is configured, the file is read and transcoded here so its
// transcoded size is known and it is not read again when streamed. Without a transcoder, the
// returned file holds no content and no descriptor; both are produced when it is streamed.
func createUploadFile(
	rootPath string,
	path string,
	encodePath PathEncoder,
	transcode ContentTranscoder,
	followSymlinks bool,
) (uploadrevision.UploadFile, *SkippedFile) {
	relPath, err := utils.ToRelativeUnixPath(rootPath, path)
	if err != nil {
		// relPath is not known yet, so the raw path is the best identifier available.
		return uploadrevision.UploadFile{}, &SkippedFile{Path: path, Reason: uploadrevision.NewFileAccessError(path, err)}
	}

	relPath = encodePath(relPath)

	info, err := statPath(path, followSymlinks)
	if err != nil {
		return uploadrevision.UploadFile{}, &SkippedFile{Path: relPath, Reason: uploadrevision.NewFileAccessError(path, err)}
	}

	// Reading a device file would never return, and symlinks are not followed unless enabled, so this has to be decided before the read.
	if !info.Mode().IsRegular() {
		return uploadrevision.UploadFile{}, &SkippedFile{Path: relPath, Reason: uploadrevision.NewSpecialFileError(relPath, info.Mode())}
	}

	if transcode != nil {
		content, readErr := openAndReadChecked(path, relPath, info)
		if readErr != nil {
			return uploadrevision.UploadFile{}, &SkippedFile{Path: relPath, Reason: readErr}
		}
		content, err = transcode(content)
		if err != nil {
			return uploadrevision.UploadFile{}, &SkippedFile{Path: relPath, Reason: uploadrevision.NewFileAccessError(path, err)}
		}
		return uploadrevision.UploadFile{
			Path:   relPath,
			Size:   int64(len(content)),
			Reader: bytes.NewReader(content),
		}, nil
	}

	if err := checkReadable(path); err != nil {
		return uploadrevision.UploadFile{}, &SkippedFile{Path: relPath, Reason: uploadrevision.NewFileAccessError(path, err)}
	}

	return uploadrevision.UploadFile{
		Path:   relPath,
		Size:   info.Size(),
		Reader: &lazyFileReader{path: path, name: relPath, followSymlinks: followSymlinks},
	}, nil
}

func batchPaths(
	rootPath string,
	paths <-chan string,
	limits uploadrevision.Limits,
	logger *zerolog.Logger,
	pathEncoder PathEncoder,
	contentTranscoder ContentTranscoder,
	followSymlinks bool,
	filters ...filter,
) iter.Seq[*batchingResult] {
	return func(yield func(*batchingResult) bool) {
		batch := newUploadBatch(limits)
		skipped := []SkippedFile{}
		batchNumber := 0
		logger.Debug().
			Int("file_count_limit", limits.FileCountLimit).
			Int64("file_size_limit_bytes", limits.FileSizeLimit).
			Int64("total_payload_limit_bytes", limits.TotalPayloadSizeLimit).
			Msg("Starting file batching")
		for path := range paths {
			file, skippedFile := createUploadFile(rootPath, path, pathEncoder, contentTranscoder, followSymlinks)
			if skippedFile != nil {
				logger.Debug().Err(skippedFile.Reason).Msgf("skipping file: %s", path)
				skipped = append(skipped, *skippedFile)
				continue
			}

			ff := applyFilters(fileToFilter{Path: file.Path, Size: file.Size}, filters...)
			if ff != nil {
				skipped = append(skipped, *ff)
				continue
			}

			if batch.wouldExceedLimits(file.Size) {
				batchNumber++
				logger.Debug().
					Int("batch_number", batchNumber).
					Int("file_count", len(batch.files)).
					Int64("total_size_bytes", batch.currentSize).
					Msg("Batch complete, starting new batch")
				if !yield(&batchingResult{batch: batch, skippedFiles: skipped}) {
					return
				}
				batch = newUploadBatch(limits)
				skipped = []SkippedFile{}
			}

			batch.addFile(file)
		}

		if !batch.isEmpty() || len(skipped) > 0 {
			yield(&batchingResult{batch: batch, skippedFiles: skipped})
		}
	}
}

func applyFilters(ff fileToFilter, filters ...filter) *SkippedFile {
	for _, filter := range filters {
		if ff := filter(ff); ff != nil {
			return ff
		}
	}

	return nil
}
