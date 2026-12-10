package utils

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/rs/zerolog"
	"golang.org/x/sync/semaphore"
	"gopkg.in/yaml.v3"

	"github.com/snyk/go-application-framework/internal/metrics"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

const (
	FF_FILE_FILTER_METACHARACTER_FIX   string = "internal_snyk_file_filter_metacharacter_fix_enabled"   // FF_FILE_FILTER_METACHARACTER_FIX (boolean) enables the fix for ignore rules and paths containing regex metacharacters
	FF_GITIGNORE_RESPECT_TRACKED_FILES string = "internal_snyk_gitignore_respect_tracked_files_enabled" // FF_GITIGNORE_RESPECT_TRACKED_FILES (boolean) enables tracked-file-aware .gitignore filtering (CLI-1411)
	FF_FILE_FILTER_GIT_SEMANTICS       string = "internal_snyk_file_filter_git_semantics_enabled"       // FF_FILE_FILTER_GIT_SEMANTICS (boolean, on unless set to false) makes the file filter skip .git folders and keeps negations from re-including files inside excluded folders, as git does
	FF_FILE_FILTER_FOLLOW_SYMLINKS     string = "internal_snyk_file_filter_follow_symlinks_enabled"     // FF_FILE_FILTER_FOLLOW_SYMLINKS (boolean) enables following symlinks below the root in FileFilter (default false)
)

// by default, all rules are valid
var defaultInvalidRules = []string{}

const gitIgnoreGlobPrefix = "#gitignore:"
const gitFolderName = ".git"

type FileFilter struct {
	path            string
	defaultRules    []string
	logger          *zerolog.Logger
	max_threads     int64
	dotSnykSections []DotSnykExcludeSectionName
	config          configuration.Configuration
	metrics         *metrics.Accumulator
	skippedCount    atomic.Int64 // reported skipped symlinks not yet added to the metric
}

// DotSnykExcludeSectionName is the name of an `exclude` section in a .snyk
// file (e.g. "code", "global", "secrets", "iac-drift"). It is a plain string so callers can
// opt into sections this package doesn't define constants for without requiring
// a code change here.
type DotSnykExcludeSectionName string

const (
	DotSnykExcludeGlobal   DotSnykExcludeSectionName = "global"
	DotSnykExcludeCode     DotSnykExcludeSectionName = "code"
	DotSnykExcludeSecrets  DotSnykExcludeSectionName = "secrets"
	DotSnykExcludeIacDrift DotSnykExcludeSectionName = "iac-drift"
)

// String implements fmt.Stringer.
func (s DotSnykExcludeSectionName) String() string {
	return string(s)
}

// DotSnykRule mirrors the relevant parts of a .snyk policy file.
// Exclude keys its sections by name (e.g. "code", "global") so new sections are picked up by
// decoding alone, without changes to this type.
// Only the sections a caller opts into are decoded into rules.
// A malformed section a caller does not request is ignored.
// A malformed section requested section is skipped.
type DotSnykRule struct {
	Exclude map[DotSnykExcludeSectionName]yaml.Node `yaml:"exclude"`
}

// File-filter metric keys have the shape "file-filter.<variant>.<metric>", except for
// metricVariantBothFixes, the target end state once both feature flags are always on,
// whose keys drop the variant segment: "file-filter.<metric>".
const (
	metricPrefix = "file-filter" // prefix for all file-filter analytics keys

	metricVariantLegacy       = "var0" // neither feature flag enabled
	metriVariantMetacharFix   = "var1" // FF_FILE_FILTER_METACHARACTER_FIX only
	metricVariantTrackedFiles = "var2" // FF_GITIGNORE_RESPECT_TRACKED_FILES only
	metricVariantBothFixes    = ""     // both feature flags enabled; the variant segment is omitted

	metricFilterInputFileCount  = "filter.inputFileCount"  // sum, across all GetFilteredFiles calls for the variant, of files offered before exclusion
	metricFilterOutputFileCount = "filter.outputFileCount" // sum, across all GetFilteredFiles calls for the variant, of files that passed exclusion
	metricFilterDurationMs      = "filter.durationMs"      // sum, across all GetFilteredFiles calls for the variant, of elapsed time including the caller's drain of the result channel

	metricRulesBuildDurationMs = "rules.durationMs" // sum, across all GetRules calls for the variant, of elapsed time for directory walk, ignore discovery, and buildGlobs

	metricSkippedSymlinkCount = "symlinks.skippedCount" // sum, across all FileFilters for the variant, of skipped symlinks reported

	// Record feature flags alongside the variant so consumers need not decode its name.
	metricFeatureMetacharFix  = "feature.metaCharFix"    // whether FF_FILE_FILTER_METACHARACTER_FIX applied to the run
	metricFeatureTrackedFiles = "feature.includeTracked" // whether FF_GITIGNORE_RESPECT_TRACKED_FILES applied to the run
	metricFeatureGitSemantics = "feature.gitSemantics"   // whether FF_FILE_FILTER_GIT_SEMANTICS applied to the run
)

type FileFilterOption func(*FileFilter) error

func WithThreadNumber(maxThreadCount int) FileFilterOption {
	return func(filter *FileFilter) error {
		if maxThreadCount > 0 {
			filter.max_threads = int64(maxThreadCount)
			return nil
		}

		return fmt.Errorf("max thread count must be greater than 0")
	}
}

// WithDotSnykSections sets which .snyk exclude sections
// (e.g. DotSnykExcludeCode, DotSnykExcludeGlobal, DotSnykExcludeSecrets, DotSnykExcludeIacDrift)
// the FileFilter applies. It replaces the FileFilter's default
// sections of DotSnykExcludeCode and DotSnykExcludeGlobal rather than adding to them. Passing an empty
// slice disables all .snyk-based exclusions.
func WithDotSnykSections(sections []DotSnykExcludeSectionName) FileFilterOption {
	return func(filter *FileFilter) error {
		filter.dotSnykSections = sections
		return nil
	}
}

// WithConfig supplies the loaded configuration; feature flag values are read when the option is applied;
// if config is nil the default config will be applied
func WithConfig(config configuration.Configuration) FileFilterOption {
	return func(filter *FileFilter) error {
		if config == nil {
			filter.config = configuration.NewWithOpts()
			return nil
		}
		filter.config = config
		return nil
	}
}

// WithMetrics supplies a recorder for aggregated file-filter analytics.
func WithMetrics(recorder metrics.Recorder) FileFilterOption {
	return func(filter *FileFilter) error {
		filter.metrics = metrics.NewAccumulator(recorder)
		return nil
	}
}

// Avoid resolving flags, which may require network access, when metrics are disabled.
func (fw *FileFilter) metricVariant() string {
	if !fw.metrics.IsRecording() {
		return ""
	}

	metacharacterFix := fw.config.GetBool(FF_FILE_FILTER_METACHARACTER_FIX)
	respectTrackedFiles := fw.config.GetBool(FF_GITIGNORE_RESPECT_TRACKED_FILES)
	gitSemantics := fw.gitSemantics()

	var variant string
	switch {
	case metacharacterFix && respectTrackedFiles:
		variant = metricVariantBothFixes
	case metacharacterFix:
		variant = metriVariantMetacharFix
	case respectTrackedFiles:
		variant = metricVariantTrackedFiles
	default:
		variant = metricVariantLegacy
	}

	fw.recordBool(variant, metricFeatureMetacharFix, func() bool { return metacharacterFix })
	fw.recordBool(variant, metricFeatureTrackedFiles, func() bool { return respectTrackedFiles })
	fw.recordBool(variant, metricFeatureGitSemantics, func() bool { return gitSemantics })

	return variant
}

// gitSemantics reports FF_FILE_FILTER_GIT_SEMANTICS, which is on unless the configuration sets it. A configuration
// that skipped the default functions, like the one NewFileFilter creates, has no value and does not read environment
// variables, so there the flag can only be turned off by setting the key explicitly.
func (fw *FileFilter) gitSemantics() bool {
	v := fw.config.Get(FF_FILE_FILTER_GIT_SEMANTICS)
	if v == nil {
		return true
	}
	if b, ok := v.(bool); ok {
		return b
	}
	return fw.config.GetBool(FF_FILE_FILTER_GIT_SEMANTICS)
}

func (fw *FileFilter) followSymlinks() bool {
	return fw.config != nil && fw.config.GetBool(FF_FILE_FILTER_FOLLOW_SYMLINKS)
}

// Avoid computing metrics when no recorder is configured.
func (fw *FileFilter) recordBool(variant, key string, getMetric func() bool) {
	if fw.metrics.IsRecording() {
		fw.metrics.RecordBool(buildMetricKey(variant, key), getMetric())
	}
}

// symlinkError reports that Path is a symbolic link.
type symlinkError struct{ Path string }

func (e *symlinkError) Error() string {
	return fmt.Sprintf("%s is a symbolic link. Snyk does not follow symbolic links; pass the real path instead.", e.Path)
}

func (fw *FileFilter) reportSkippedSymlink(path string) {
	fw.logger.Debug().Err(&symlinkError{Path: filepath.Clean(path)}).Msg("skipping symbolic link")
	if fw.metrics.IsRecording() {
		fw.skippedCount.Add(1)
	}
}

// flushSkippedSymlinkCount adds the symlinks reported since the last flush to the metric in one step, as a
// folder tree can hold thousands of them and resolving the variant costs feature flag lookups.
func (fw *FileFilter) flushSkippedSymlinkCount() {
	if count := fw.skippedCount.Swap(0); count > 0 {
		fw.metrics.AddToSum(buildMetricKey(fw.metricVariant(), metricSkippedSymlinkCount), int(count))
	}
}

func (fw *FileFilter) recordSumLazy(variant, key string, getMetric func() int) {
	if fw.metrics.IsRecording() {
		fw.metrics.AddToSum(buildMetricKey(variant, key), getMetric())
	}
}

func buildMetricKey(variant, key string) string {
	if variant == metricVariantBothFixes {
		return fmt.Sprintf("%s.%s", metricPrefix, key)
	}
	return fmt.Sprintf("%s.%s.%s", metricPrefix, variant, key)
}

// NewFileFilter creates a FileFilter rooted at path. Without WithConfig, FF_FILE_FILTER_METACHARACTER_FIX
// and FF_GITIGNORE_RESPECT_TRACKED_FILES default to disabled (legacy), FF_FILE_FILTER_FOLLOW_SYMLINKS
// defaults to disabled, and FF_FILE_FILTER_GIT_SEMANTICS defaults to enabled.
func NewFileFilter(path string, logger *zerolog.Logger, options ...FileFilterOption) *FileFilter {
	filter := &FileFilter{
		path:            path,
		defaultRules:    []string{"**/.git/**"},
		logger:          logger,
		max_threads:     int64(runtime.NumCPU()),
		dotSnykSections: []DotSnykExcludeSectionName{DotSnykExcludeCode, DotSnykExcludeGlobal}, // init default with DotSnykExcludeCode and DotSnykExcludeGlobal to keep it backwards compatible
		metrics:         metrics.NewAccumulator(nil),
	}

	options = append([]FileFilterOption{WithConfig(nil)}, options...)

	for _, option := range options {
		err := option(filter)
		if err != nil {
			logger.Err(err).Msg("failed to apply option for FileFilter")
		}
	}

	return filter
}

func NewFileFilterFromConfig(path string, logger *zerolog.Logger, config configuration.Configuration, options ...FileFilterOption) *FileFilter {
	allOptions := append([]FileFilterOption{WithConfig(config)}, options...)
	return NewFileFilter(path, logger, allOptions...)
}

// GetAllFiles traverses a given dir path and fetches all filesToFilter in the directory.
// A symlinked directory root is always walked; symlinks below the root are skipped unless
// FF_FILE_FILTER_FOLLOW_SYMLINKS is enabled, in which case symlinked directories are walked
// recursively with cycle and duplicate-target protection while broken, unreadable, cyclic,
// or duplicate symlinks are skipped.
// Symlinks skipped because FF_FILE_FILTER_FOLLOW_SYMLINKS is disabled are logged and counted by WithMetrics;
// broken, unreadable, cyclic, or duplicate symlinks skipped while following are debug-logged only.
// With FF_FILE_FILTER_GIT_SEMANTICS, folders named .git are not entered.
func (fw *FileFilter) GetAllFiles() chan string {
	return fw.walkFiles(true, nil, nil)
}

func appendAncestorChain(infos []os.FileInfo, start string) ([]os.FileInfo, error) {
	for cur := start; ; {
		info, statErr := os.Stat(cur)
		if statErr != nil {
			if len(infos) == 0 {
				return nil, statErr
			}
			break
		}
		if !sameAsAny(info, infos) {
			infos = append(infos, info)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return infos, nil
}

func ancestorInfos(dir string) ([]os.FileInfo, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	infos, err := appendAncestorChain(nil, abs)
	if err != nil {
		return nil, err
	}
	if resolved, evalErr := filepath.EvalSymlinks(abs); evalErr == nil && resolved != abs {
		if combined, err := appendAncestorChain(infos, resolved); err == nil {
			infos = combined
		}
	}
	return infos, nil
}

func sameAsAny(info os.FileInfo, list []os.FileInfo) bool {
	for _, candidate := range list {
		if os.SameFile(info, candidate) {
			return true
		}
	}
	return false
}

func isGitTarget(entryPath, realRoot string) bool {
	absEntry, err := filepath.Abs(entryPath)
	if err != nil {
		return true
	}
	realPath, err := filepath.EvalSymlinks(absEntry)
	if err != nil {
		return true
	}
	if filepath.Base(realPath) == gitFolderName {
		return true
	}
	sep := string(filepath.Separator)
	parts := strings.Split(realPath, sep)
	if realRoot != "" {
		rootParts := strings.Split(realRoot, sep)
		common := 0
		for common < len(parts) && common < len(rootParts) && parts[common] == rootParts[common] {
			common++
		}
		parts = parts[common:]
	}
	return slices.Contains(parts, gitFolderName)
}

type fileWalker struct {
	fw               *FileFilter
	followSymlinks   bool
	gitSemantics     bool
	reportSymlinks   bool
	realRoot         string
	followedSymlinks []os.FileInfo
	activeAncestors  []os.FileInfo
	filesCh          chan<- string
	onSymlinkStatErr func(path string, err error) error
	onDirErr         func(path string, err error) error
	abortErr         error
}

// GetRules walks without reporting symlinks, as the GetAllFiles walk that follows it reports the same ones.
func (fw *FileFilter) walkFiles(
	reportSymlinks bool,
	onSymlinkStatErr func(path string, err error) error,
	onDirErr func(path string, err error) error,
) chan string {
	filesCh := make(chan string)
	go func() {
		defer close(filesCh)
		defer fw.flushSkippedSymlinkCount()

		followSymlinks := fw.followSymlinks()
		rootInfo, err := os.Stat(fw.path)
		if err != nil {
			fw.logger.Error().Msgf("walk dir failed: %v", err)
			return
		}
		if !rootInfo.IsDir() {
			if followSymlinks || !isSymlink(fw.path) {
				filesCh <- fw.path
			} else if reportSymlinks {
				fw.reportSkippedSymlink(fw.path)
			}
			return
		}

		w := &fileWalker{
			fw:               fw,
			followSymlinks:   followSymlinks,
			gitSemantics:     fw.gitSemantics(),
			reportSymlinks:   reportSymlinks,
			filesCh:          filesCh,
			onSymlinkStatErr: onSymlinkStatErr,
			onDirErr:         onDirErr,
		}
		if w.followSymlinks {
			ancestors, ancErr := ancestorInfos(fw.path)
			if ancErr != nil {
				fw.logger.Error().Msgf("walk dir failed: %v", ancErr)
				return
			}
			w.activeAncestors = ancestors
			if absRoot, absErr := filepath.Abs(fw.path); absErr == nil {
				if resolved, evalErr := filepath.EvalSymlinks(absRoot); evalErr == nil {
					w.realRoot = resolved
				}
			}
		}

		if err := w.walkDir(fw.path, false); err != nil && w.abortErr == nil {
			fw.logger.Error().Msgf("walk dir failed: %v", err)
		}
	}()

	return filesCh
}

func (w *fileWalker) walkDir(dir string, inSymlink bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if inSymlink {
			if w.onDirErr != nil {
				if cbErr := w.onDirErr(dir, err); cbErr != nil {
					w.abortErr = cbErr
					return cbErr
				}
			}
			w.fw.logger.Debug().Err(err).Str("path", dir).Msg("skipping unreadable symlinked directory")
			return nil
		}
		return err
	}

	for _, entry := range entries {
		entryPath := filepath.Join(dir, entry.Name())
		if entry.Type()&fs.ModeSymlink != 0 {
			if !w.followSymlinks {
				if w.reportSymlinks {
					w.fw.reportSkippedSymlink(entryPath)
				}
				continue
			}
			if err := w.walkSymlink(entryPath, entry.Name()); err != nil {
				return err
			}
			continue
		}
		if entry.IsDir() {
			if w.gitSemantics && entry.Name() == gitFolderName {
				continue
			}
			if err := w.walkDir(entryPath, inSymlink); err != nil {
				return err
			}
			continue
		}
		w.filesCh <- entryPath
	}
	return nil
}

func (w *fileWalker) walkSymlink(entryPath, name string) error {
	if w.gitSemantics && name == gitFolderName {
		return nil
	}
	info, statErr := os.Stat(entryPath)
	if statErr != nil {
		if w.onSymlinkStatErr != nil {
			if cbErr := w.onSymlinkStatErr(entryPath, statErr); cbErr != nil {
				w.abortErr = cbErr
				return cbErr
			}
		}
		w.fw.logger.Debug().Err(statErr).Str("path", entryPath).Msg("skipping symbolic link")
		return nil
	}
	if w.gitSemantics && isGitTarget(entryPath, w.realRoot) {
		return nil
	}
	if !info.IsDir() {
		w.filesCh <- entryPath
		return nil
	}
	return w.walkSymlinkDir(entryPath, info)
}

func (w *fileWalker) walkSymlinkDir(entryPath string, info os.FileInfo) error {
	parentAncestors, parentErr := ancestorInfos(filepath.Dir(entryPath))
	if parentErr != nil {
		w.fw.logger.Debug().Err(parentErr).Str("path", entryPath).Msg("skipping symbolic link")
		return nil
	}
	if sameAsAny(info, w.followedSymlinks) || sameAsAny(info, w.activeAncestors) || sameAsAny(info, parentAncestors) {
		w.fw.logger.Debug().Str("path", entryPath).Msg("skipping already visited symlinked directory")
		return nil
	}
	w.followedSymlinks = append(w.followedSymlinks, info)
	prevLen := len(w.activeAncestors)
	for _, anc := range parentAncestors {
		if !sameAsAny(anc, w.activeAncestors) {
			w.activeAncestors = append(w.activeAncestors, anc)
		}
	}
	if len(w.activeAncestors) > prevLen {
		defer func() {
			w.activeAncestors = w.activeAncestors[:prevLen]
		}()
	}
	return w.walkDir(entryPath, true)
}

// GetRules builds a list of glob patterns that can be used to filter filesToFilter.
// Symlinked rule files below the root are skipped unless FF_FILE_FILTER_FOLLOW_SYMLINKS is enabled;
// non-regular and missing rule files (including dangling symlinks) are skipped, while other stat or read errors are returned.
func (fw *FileFilter) GetRules(ruleFiles []string) ([]string, error) {
	variant := fw.metricVariant()
	start := time.Now()
	defer fw.recordSumLazy(variant, metricRulesBuildDurationMs, func() int {
		return int(time.Since(start).Milliseconds())
	})

	var walkErr error
	files := fw.walkFiles(
		false,
		func(entryPath string, statErr error) error {
			if !errors.Is(statErr, fs.ErrNotExist) && slices.Contains(ruleFiles, filepath.Base(entryPath)) {
				walkErr = statErr
				return statErr
			}
			return nil
		},
		func(_ string, dirErr error) error {
			if !errors.Is(dirErr, fs.ErrNotExist) {
				walkErr = dirErr
				return dirErr
			}
			return nil
		},
	)

	// iterate filesToFilter channel and find ignore filesToFilter
	var ignoreFiles = make([]string, 0)
	for file := range files {
		fileName := filepath.Base(file)
		for _, ruleFile := range ruleFiles {
			if fileName == ruleFile {
				info, err := os.Stat(file)
				if err != nil {
					if errors.Is(err, fs.ErrNotExist) {
						continue
					}
					for range files {
					}
					return nil, err
				}
				if !info.Mode().IsRegular() {
					continue
				}
				ignoreFiles = append(ignoreFiles, file)
			}
		}
	}
	if walkErr != nil {
		return nil, walkErr
	}

	sortRuleFiles(fw.path, ignoreFiles)

	// iterate ignore filesToFilter and extract glob patterns
	globs, err := fw.buildGlobs(ignoreFiles)
	if err != nil {
		return nil, err
	}

	rules := append(fw.defaultRules, globs...)

	return rules, nil
}

// sortRuleFiles orders rule files shallowest folder first so parent rules precede nested ones,
// matching git precedence even when a folder name sorts before a rule file (e.g. ".github" before ".gitignore").
func sortRuleFiles(root string, files []string) {
	base := filepath.Clean(root)
	depth := func(file string) int {
		rel, err := filepath.Rel(base, filepath.Dir(file))
		if err != nil || rel == "." {
			return 0
		}
		return strings.Count(filepath.ToSlash(rel), "/") + 1
	}
	slices.SortFunc(files, func(a, b string) int {
		if d := cmp.Compare(depth(a), depth(b)); d != 0 {
			return d
		}
		if d := cmp.Compare(filepath.Dir(a), filepath.Dir(b)); d != 0 {
			return d
		}
		return cmp.Compare(filepath.Base(a), filepath.Base(b))
	})
}

// GetFilteredFiles returns a filtered channel of filepaths from a given channel of filespaths and glob patterns to filter on.
// With FF_FILE_FILTER_GIT_SEMANTICS, which is on unless the configuration sets it to false, a file inside an excluded
// folder below the FileFilter's path is filtered out even if a later negation matches it, as in git, and paths with a
// .git element are filtered out whatever the rules say. Unless FF_FILE_FILTER_FOLLOW_SYMLINKS is enabled, symlinks
// and files inside a symlinked folder below the FileFilter's path are filtered out. Each skipped symlink is logged and
// counted by WithMetrics once per run; for a file below a symlinked folder, the topmost symlinked folder below the
// FileFilter's path is reported.
func (fw *FileFilter) GetFilteredFiles(filesCh chan string, globs []string) chan string {
	var filteredFilesCh = make(chan string)

	go func() {
		start := time.Now()

		// Building the predicate is part of the run: with FF_GITIGNORE_RESPECT_TRACKED_FILES it
		// opens the repository and reads the git index, so it is timed alongside the filtering.
		folders := fw.newFolderExclusions(fw.path, globs)

		var matching sync.WaitGroup
		defer close(filteredFilesCh)
		defer matching.Wait()
		fw.filterFiles(folders.matchAhead(filesCh, fw.max_threads, &matching), folders.isExcluded, filteredFilesCh, start)
	}()

	return filteredFilesCh
}

// filterFiles consumes files from filesCh, filters them using isExcluded, and sends
// non-excluded files to filteredFilesCh. It records metrics.
func (fw *FileFilter) filterFiles(filesCh <-chan string, isExcluded func(string) bool, filteredFilesCh chan<- string, start time.Time) {
	ctx := context.Background()
	availableThreads := semaphore.NewWeighted(fw.max_threads)
	variant := fw.metricVariant()
	var resolvedFileCount atomic.Int64
	candidateFileCount := 0

	for file := range filesCh {
		candidateFileCount++
		err := availableThreads.Acquire(ctx, 1)
		if err != nil {
			fw.logger.Err(err).Msg("failed to limit threads")
		}
		go func(f string) {
			defer availableThreads.Release(1)
			if !isExcluded(f) {
				filteredFilesCh <- f
				resolvedFileCount.Add(1)
			}
		}(file)
	}

	// wait until the last thread is done
	err := availableThreads.Acquire(ctx, fw.max_threads)
	if err != nil {
		fw.logger.Err(err).Msg("failed to wait for all threads")
	}

	fw.flushSkippedSymlinkCount()

	// Record metrics
	fw.recordSumLazy(variant, metricFilterInputFileCount, func() int {
		return candidateFileCount
	})
	fw.recordSumLazy(variant, metricFilterOutputFileCount, func() int {
		return int(resolvedFileCount.Load())
	})
	fw.recordSumLazy(variant, metricFilterDurationMs, func() int { return int(time.Since(start).Milliseconds()) })
}

// buildGlobs iterates a list of ignore filesToFilter and returns a list of glob patterns that can be used to test for ignored filesToFilter
func (fw *FileFilter) buildGlobs(ignoreFiles []string) ([]string, error) {
	if len(ignoreFiles) == 0 {
		return nil, nil
	}

	enableMetacharacterFix := fw.config.GetBool(FF_FILE_FILTER_METACHARACTER_FIX)
	respectGitIgnoreTrackedFiles := fw.config.GetBool(FF_GITIGNORE_RESPECT_TRACKED_FILES)
	gitSemantics := fw.gitSemantics()

	var globs = make([]string, 0)
	for _, ignoreFile := range ignoreFiles {
		var content []byte
		content, err := os.ReadFile(ignoreFile)
		if err != nil {
			return nil, err
		}

		if filepath.Base(ignoreFile) == ".snyk" { // .snyk files are yaml files and should be parsed differently
			parsedRules := fw.parseDotSnykFile(content, filepath.Dir(ignoreFile), enableMetacharacterFix, gitSemantics)
			globs = append(globs, parsedRules...)
		} else { // .gitignore, .dcignore, etc. are just a list of ignore rules
			parsedRules := parseIgnoreFile(content, filepath.Dir(ignoreFile), enableMetacharacterFix, gitSemantics)
			if filepath.Base(ignoreFile) == ".gitignore" && respectGitIgnoreTrackedFiles {
				for i, rule := range parsedRules {
					parsedRules[i] = gitIgnoreGlobPrefix + rule
				}
			}
			globs = append(globs, parsedRules...)
		}
	}

	return globs, nil
}

type trackedFiles struct {
	repoRoot string
	paths    map[string]bool
}

// ruleMatcher pairs the compiled rules with their negated rules, the only rules that can re-include
// a file below an excluded folder.
type ruleMatcher struct {
	rules     *scopedMatcher
	negations *scopedMatcher // nil when no rule is negated
}

// matchEveryPath compiles to "^(|.*/)|(|/.*)$" and matches every path; "*" misses some paths with newlines.
const matchEveryPath = "|"

// compileRuleMatcher returns a ruleMatcher containing rules - all globs compiled; and negations - the "!" globs
// compiled plus matchEveryPath, so that negations.MatchesPath(f) is false iff a "!" glob matches f. negations is
// nil if there are no "!" globs. Negated globs are detected as go-gitignore does.
func compileRuleMatcher(globs []string) ruleMatcher {
	rules := newScopedMatcher(globs)

	var negated []string
	for _, glob := range globs {
		if _, isNegated := globPattern(glob); isNegated {
			negated = append(negated, glob)
		}
	}

	var negations *scopedMatcher
	if len(negated) > 0 {
		negations = newScopedMatcher(append([]string{matchEveryPath}, negated...))
	}

	return ruleMatcher{rules: rules, negations: negations}
}

// potentiallyReincluded reports whether file, inside an excluded folder, may be re-included by a negation rule.
// Only needed when FF_FILE_FILTER_GIT_SEMANTICS is false; otherwise nothing can re-include it.
//
// go-gitignore compiled patterns always end in "(|/.*)$" or "/(|.*)$", so a non-negated pattern that
// matches a folder also matches every path below it, and only a negation can re-include the file.
func (m ruleMatcher) potentiallyReincluded(file string) bool {
	if strings.ContainsRune(file, '\n') {
		// "." in the compiled patterns does not match a newline, so we can't confidently say nothing re-includes it.
		// Leave it to the full matcher.
		return true
	}
	if m.negations == nil {
		return false
	}
	return !m.negations.MatchesPath(filepath.ToSlash(file))
}

// exclusionPredicate decides whether a file is excluded. Tracked files are matched against other,
// which leaves out .gitignore rules, when FF_GITIGNORE_RESPECT_TRACKED_FILES applies.
type exclusionPredicate struct {
	all          ruleMatcher
	other        ruleMatcher
	tracked      *trackedFiles // nil when tracked files are matched like any other file
	gitSemantics bool          // FF_FILE_FILTER_GIT_SEMANTICS
}

// newExclusionPredicate builds the predicate GetFilteredFiles applies. With
// FF_GITIGNORE_RESPECT_TRACKED_FILES, .gitignore rules are exempt for files git tracks.
func (fw *FileFilter) newExclusionPredicate(root string, globs []string) *exclusionPredicate {
	gitSemantics := fw.gitSemantics()
	if !fw.config.GetBool(FF_GITIGNORE_RESPECT_TRACKED_FILES) {
		return &exclusionPredicate{all: compileRuleMatcher(globs), gitSemantics: gitSemantics}
	}

	allGlobs := make([]string, 0, len(globs))
	hasGitignoreGlobs := false
	for _, glob := range globs {
		if gitignoreGlob, ok := strings.CutPrefix(glob, gitIgnoreGlobPrefix); ok {
			allGlobs = append(allGlobs, gitignoreGlob)
			hasGitignoreGlobs = true
			continue
		}
		allGlobs = append(allGlobs, glob)
	}

	p := &exclusionPredicate{all: compileRuleMatcher(allGlobs), gitSemantics: gitSemantics}

	if !hasGitignoreGlobs {
		return p
	}

	tracked := fw.readTrackedFiles(root)
	if tracked == nil {
		return p
	}

	p.other = compileRuleMatcher(globs)
	p.tracked = tracked
	return p
}

func (p *exclusionPredicate) isTracked(file string) bool {
	if p.tracked == nil {
		return false
	}
	relativePath, err := filepath.Rel(p.tracked.repoRoot, file)
	if err != nil {
		return false
	}
	return p.tracked.paths[filepath.ToSlash(relativePath)]
}

func (p *exclusionPredicate) matcherFor(file string) ruleMatcher {
	if p.isTracked(file) {
		return p.other
	}
	return p.all
}

func (p *exclusionPredicate) isExcluded(file string) bool {
	return p.matcherFor(file).rules.MatchesPath(filepath.ToSlash(file))
}

func (p *exclusionPredicate) folderState(dir string, parent excludedFolder) excludedFolder {
	slashDir := filepath.ToSlash(dir)
	return excludedFolder{
		byAll:   parent.byAll || p.all.rules.MatchesPath(slashDir),
		byOther: p.tracked != nil && (parent.byOther || p.other.rules.MatchesPath(slashDir)),
	}
}

func (p *exclusionPredicate) excludedByFolder(file string, folder excludedFolder) bool {
	if !folder.byAll && !folder.byOther {
		return false
	}
	matcher, excluded := p.all, folder.byAll
	if p.isTracked(file) {
		matcher, excluded = p.other, folder.byOther
	}
	return excluded && (p.gitSemantics || !matcher.potentiallyReincluded(file))
}

func (fw *FileFilter) readTrackedFiles(root string) *trackedFiles {
	repo, err := git.PlainOpenWithOptions(root, &git.PlainOpenOptions{
		DetectDotGit: true,
	})
	if err != nil {
		fw.logger.Debug().Msgf("failed to open git repository: %v", err)
		return nil
	}

	worktree, err := repo.Worktree()
	if err != nil {
		fw.logger.Debug().Msgf("failed to get worktree: %v", err)
		return nil
	}

	gitIndex, err := repo.Storer.Index()
	if err != nil {
		fw.logger.Debug().Msgf("failed to get git index: %v", err)
		return nil
	}

	repoRoot, err := matchingRepositoryRoot(root, worktree.Filesystem.Root())
	if err != nil {
		fw.logger.Debug().Msgf("failed to resolve git repository root: %v", err)
		return nil
	}

	paths := make(map[string]bool, len(gitIndex.Entries))
	for _, entry := range gitIndex.Entries {
		paths[entry.Name] = true
	}

	return &trackedFiles{repoRoot: repoRoot, paths: paths}
}

func matchingRepositoryRoot(scanRoot, worktreeRoot string) (string, error) {
	absoluteScanRoot, err := filepath.Abs(scanRoot)
	if err != nil {
		return "", err
	}

	resolvedScanRoot, err := filepath.EvalSymlinks(absoluteScanRoot)
	if err != nil {
		return "", err
	}

	resolvedWorktreeRoot, err := filepath.EvalSymlinks(worktreeRoot)
	if err != nil {
		return "", err
	}

	relativeRoot, err := filepath.Rel(resolvedScanRoot, resolvedWorktreeRoot)
	if err != nil {
		return "", err
	}

	return filepath.Clean(filepath.Join(scanRoot, relativeRoot)), nil
}

// parseDotSnykFile builds a list of glob patterns from a given .snyk style file
func (fw *FileFilter) parseDotSnykFile(content []byte, filePath string, enableMetacharacterFix bool, gitSemantics bool) []string {
	var rules DotSnykRule
	err := yaml.Unmarshal(content, &rules)
	if err != nil {
		fw.logger.Error().Msgf("parse .snyk failed: %v", err)
		return nil
	}

	// collect rules according to fw.dotSnykSections, decoding each requested
	// section independently so a malformed section we don't care about (or a
	// malformed sibling of one we do) cannot drop the sections we do apply.
	var allRules []dotSnykExclude
	for _, section := range fw.dotSnykSections {
		node, ok := rules.Exclude[section]
		if !ok {
			continue
		}

		var sectionRules []dotSnykExclude
		if err := node.Decode(&sectionRules); err != nil {
			fw.logger.Error().Msgf("parse .snyk section %q failed: %v", section, err)
			continue
		}

		allRules = append(allRules, sectionRules...)
	}

	var globs []string

	for _, rule := range allRules {
		isExpired, err := rule.IsExpired()

		// treat invalid expires as not expired
		if err != nil {
			fw.logger.Error().Msgf("parse .snyk expires: %v", err)
		}

		if isExpired {
			continue
		}

		// skip absolute paths as they're only relevant for a local file system
		if filepath.IsAbs(rule.Path) {
			fw.logger.Warn().Msgf("Absolute paths are currently not supported when excluding files (%s)", rule.Path)
			continue
		}

		globs = append(globs, parseIgnoreRuleToGlobs(rule.Path, filePath, defaultInvalidRules, enableMetacharacterFix, gitSemantics)...)
	}
	return globs
}

type dotSnykExclude struct {
	Path       string
	expireTime time.Time
	parseError error
}

// newDotSnykExclude creates a new dotSnykExclude with parsed expiry time
func newDotSnykExclude(path string, expiresStr string) dotSnykExclude {
	expireTime, parseError := parseExpireTime(expiresStr)
	return dotSnykExclude{
		Path:       path,
		expireTime: expireTime,
		parseError: parseError,
	}
}

// IsExpired returns true if the exclude rule is expired
func (dse *dotSnykExclude) IsExpired() (expired bool, err error) {
	if dse.parseError != nil {
		return false, dse.parseError
	}

	if dse.expireTime.IsZero() {
		return false, nil
	}

	return time.Now().After(dse.expireTime), nil
}

// UnmarshalYAML implements the yaml.Unmarshaler interface
// It correctly unmarshals a .snyk style exclude rule
func (dse *dotSnykExclude) UnmarshalYAML(d *yaml.Node) error {
	if d == nil {
		return nil
	}

	// handle scalar format: "- /path/to/file"
	if d.Kind == yaml.ScalarNode {
		*dse = newDotSnykExclude(d.Value, "")
		return nil
	}

	// handle map format: "- /path/to/file: {expires: ..., reason: ...}"
	// In YAML node structure: Content[0] = key node (path), Content[1] = value node (metadata map)
	if d.Kind == yaml.MappingNode {
		if len(d.Content) < 2 {
			return fmt.Errorf("invalid mapping node: expected at least 2 content nodes, got %d", len(d.Content))
		}

		// Extract path from key node
		keyNode := d.Content[0]
		if keyNode.Kind != yaml.ScalarNode {
			return fmt.Errorf("expected scalar node for path, got %v", keyNode.Kind)
		}
		path := keyNode.Value

		// Extract expires from value node (metadata map)
		var expiresStr string
		valueNode := d.Content[1]
		if valueNode.Kind == yaml.MappingNode {
			var metadata map[string]string
			if err := valueNode.Decode(&metadata); err != nil {
				return err
			}
			expiresStr = metadata["expires"]
		}

		*dse = newDotSnykExclude(path, expiresStr)
		return nil
	}

	return fmt.Errorf("unexpected yaml node kind: %v", d.Kind)
}

// parseExpireTime attempts to parse the expires string using multiple date formats
func parseExpireTime(expiresStr string) (time.Time, error) {
	if expiresStr == "" {
		return time.Time{}, nil
	}

	formats := []string{
		time.RFC3339,
		time.RFC1123Z,
		time.DateOnly,
		time.StampMilli,
	}

	var lastErr error
	for _, format := range formats {
		if t, err := time.Parse(format, expiresStr); err == nil {
			return t, nil
		} else {
			lastErr = err
		}
	}

	// Return error if all formats failed
	return time.Time{}, fmt.Errorf("failed to parse expires time '%s': %w", expiresStr, lastErr)
}

// parseIgnoreFile builds a list of glob patterns from a given .gitignore style file.
func parseIgnoreFile(content []byte, filePath string, enableMetacharacterFix bool, gitSemantics bool) []string {
	var ignores []string
	lines := strings.Split(string(content), "\n")

	// Invalid .gitignore style patterns
	invalidRules := []string{"."}

	for _, line := range lines {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		globs := parseIgnoreRuleToGlobs(line, filePath, invalidRules, enableMetacharacterFix, gitSemantics)
		ignores = append(ignores, globs...)
	}
	return ignores
}

// ruleRegexMetaChars are regex metacharacters that gitignore treats as literal, so they must be
// escaped before the rule reaches the regex-based go-gitignore matcher (e.g. a folder literally
// named "build (old)"). Glob syntax the matcher relies on is deliberately excluded: "*", "?",
// "[", "]" (wildcards / character classes) and "^" (character-class negation, e.g. "cache[^S]").
var ruleRegexMetaChars = map[byte]bool{
	'$': true,
	'(': true,
	')': true,
	'+': true,
	'|': true,
	'{': true,
	'}': true,
}

// escapeIgnoreRuleMetaChars escapes regex metacharacters in an ignore rule that gitignore treats
// as literal, so they match literally instead of being interpreted by go-gitignore's regex
// engine. This is the fixed behavior, gated behind FF_FILE_FILTER_METACHARACTER_FIX.
func escapeIgnoreRuleMetaChars(rule string) string {
	var result strings.Builder
	for i := 0; i < len(rule); i++ {
		ch := rule[i]
		if ruleRegexMetaChars[ch] {
			result.WriteByte('\\')
		}
		result.WriteByte(ch)
	}
	return result.String()
}

// escapeSpecialGlobCharsLegacy escapes special characters that should be treated literally in
// glob patterns. Special Characters to escape: $
// This is the legacy behavior, to be removed in future releases.
func escapeSpecialGlobCharsLegacy(rule string) string {
	var result strings.Builder
	for i := 0; i < len(rule); i++ {
		ch := rule[i]
		switch ch {
		case '$':
			result.WriteByte('\\')
			result.WriteByte(ch)
		default:
			result.WriteByte(ch)
		}
	}
	return result.String()
}

// joinGlob joins path parts like path.Join but preserves a leading "//" (UNC path prefix).
// path.Clean (called by path.Join) collapses "//" to "/", which breaks UNC paths on Windows.
func joinGlob(parts ...string) string {
	result := path.Join(parts...)
	if len(parts) > 0 && strings.HasPrefix(parts[0], "//") && !strings.HasPrefix(result, "//") {
		result = "/" + result
	}
	return result
}

// parseIgnoreRuleToGlobs contains the business logic to build glob patterns from a given ignore file
// we try to implement the same logic as gitignore pattern format - https://git-scm.com/docs/gitignore#_pattern_format
func parseIgnoreRuleToGlobs(rule string, filePath string, invalidRules []string, enableMetacharacterFix bool, gitSemantics bool) (globs []string) {
	// Mappings from .gitignore format to glob format:
	// `/foo/` => `/foo/**` (meaning: Ignore root (not sub) foo dir and its paths underneath.)
	// `/foo`	=> `/foo/**`, `/foo` (meaning: Ignore root (not sub) file and dir and its paths underneath.)
	// `foo/` => `**/foo/**` (meaning: Ignore (root/sub) foo dirs and their paths underneath.)
	// `foo/**` => `**/foo/*/**`, `**/foo/**` without FF_FILE_FILTER_GIT_SEMANTICS (meaning: Ignore the paths underneath (root/sub) foo dirs.)
	// `foo` => `**/foo/**`, `foo` (meaning: Ignore (root/sub) foo filesToFilter and dirs and their paths underneath.)

	if gitSemantics {
		rule = trimTrailingWhitespace(rule)
		// An empty rule or a negation of nothing would otherwise match everything.
		if rule == "" || rule == "!" {
			return globs
		}
	}

	// If a rule is invalid, we skip it
	if slices.Contains(invalidRules, strings.TrimSpace(rule)) {
		return globs
	}

	if !enableMetacharacterFix {
		return parseIgnoreRuleToGlobsLegacy(rule, filePath, gitSemantics)
	}

	prefix := ""
	const negation = "!"
	const slash = "/"
	const all = "**"
	baseDir := filepath.ToSlash(filePath)
	baseDir = regexp.QuoteMeta(baseDir)
	// Undo escaping for chars that go-gitignore already escapes internally,
	// otherwise they get double-escaped and fail to match literal paths.
	baseDir = strings.ReplaceAll(baseDir, `\.`, ".")
	baseDir = strings.ReplaceAll(baseDir, `\?`, "?")

	if strings.HasPrefix(rule, negation) {
		rule = rule[1:]
		prefix = negation
	}

	// Special case: "/" pattern has no effect in gitignore
	if rule == slash {
		return globs
	}

	startingSlash := strings.HasPrefix(rule, slash)
	startingGlobstar := strings.HasPrefix(rule, all)
	endingSlash := strings.HasSuffix(rule, slash)
	endingGlobstar := strings.HasSuffix(rule, all)

	rule = gitSemanticsGlobstar(rule, gitSemantics)

	if startingSlash || startingGlobstar {
		// case `/foo/`, `/foo` => `{baseDir}/foo/**`
		// case `**/foo/`, `**/foo` => `{baseDir}/**/foo/**`
		if !endingGlobstar {
			glob := prefix + joinGlob(baseDir, escapeIgnoreRuleMetaChars(rule), all)
			globs = append(globs, glob)
		}
		// case `/foo` => `{baseDir}/foo`
		// case `**/foo` => `{baseDir}/**/foo`
		// case `/foo/**` => `{baseDir}/foo/**` (git semantics off)
		// case `/foo/*/**` => `{baseDir}/foo/*/**` (git semantics on, rewritten prior)
		// case `**/foo/**` => `{baseDir}/**/foo/**` (git semantics off)
		// case `**/foo/*/**` => `{baseDir}/**/foo/*/**` (git semantics on, rewritten prior)
		if !endingSlash {
			glob := prefix + joinGlob(baseDir, escapeIgnoreRuleMetaChars(rule))
			globs = append(globs, glob)
		}
	} else {
		// case `foo/`, `foo` => `{baseDir}/**/foo/**`
		if !endingGlobstar {
			glob := prefix + joinGlob(baseDir, all, escapeIgnoreRuleMetaChars(rule), all)
			globs = append(globs, glob)
		}
		// case `foo` => `{baseDir}/**/foo`
		// case `foo/**` => `{baseDir}/**/foo/**` (git semantics off)
		// case `foo/*/**` => `{baseDir}/**/foo/*/**` (git semantics on, rewritten prior)
		if !endingSlash {
			glob := prefix + joinGlob(baseDir, all, escapeIgnoreRuleMetaChars(rule))
			globs = append(globs, glob)
		}
	}
	return globs
}

// trimTrailingWhitespace removes what git ignores at the end of a rule: one "\r", then trailing spaces unless
// the last one is escaped with a backslash. It has to run before the rule is classified by its suffix.
func trimTrailingWhitespace(rule string) string {
	rule = strings.TrimSuffix(rule, "\r")
	trimmed := strings.TrimRight(rule, " ")
	trailingBackslashes := len(trimmed) - len(strings.TrimRight(trimmed, `\`))
	if trimmed != rule && trailingBackslashes%2 == 1 {
		return trimmed + " "
	}
	return trimmed
}

// gitSemanticsGlobstar rewrites a rule ending in /** to match only what is inside a folder, not the folder itself.
// That keeps the folder from being pruned, so a later negation can re-include a file inside it.
func gitSemanticsGlobstar(rule string, gitSemantics bool) string {
	const all = "**"
	const slash = "/"
	if gitSemantics && (rule == all || strings.HasSuffix(rule, slash+all)) {
		return strings.TrimSuffix(rule, all) + "*" + slash + all
	}
	return rule
}

// parseIgnoreRuleToGlobsLegacy to be removed in future releases.
func parseIgnoreRuleToGlobsLegacy(rule string, filePath string, gitSemantics bool) (globs []string) {
	prefix := ""
	const negation = "!"
	const slash = "/"
	const all = "**"
	baseDir := filepath.ToSlash(filePath)

	if strings.HasPrefix(rule, negation) {
		rule = rule[1:]
		prefix = negation
	}

	// Special case: "/" pattern has no effect in gitignore
	if rule == slash {
		return globs
	}

	startingSlash := strings.HasPrefix(rule, slash)
	startingGlobstar := strings.HasPrefix(rule, all)
	endingSlash := strings.HasSuffix(rule, slash)
	endingGlobstar := strings.HasSuffix(rule, all)

	rule = gitSemanticsGlobstar(rule, gitSemantics)

	if startingSlash || startingGlobstar {
		// case `/foo/`, `/foo` => `{baseDir}/foo/**`
		// case `**/foo/`, `**/foo` => `{baseDir}/**/foo/**`
		if !endingGlobstar {
			glob := filepath.ToSlash(prefix + filepath.Join(baseDir, rule, all))
			globs = append(globs, escapeSpecialGlobCharsLegacy(glob))
		}
		// case `/foo` => `{baseDir}/foo`
		// case `**/foo` => `{baseDir}/**/foo`
		// case `/foo/**` => `{baseDir}/foo/**` (git semantics off)
		// case `/foo/*/**` => `{baseDir}/foo/*/**` (git semantics on, rewritten prior)
		// case `**/foo/**` => `{baseDir}/**/foo/**` (git semantics off)
		// case `**/foo/*/**` => `{baseDir}/**/foo/*/**` (git semantics on, rewritten prior)
		if !endingSlash {
			glob := filepath.ToSlash(prefix + filepath.Join(baseDir, rule))
			globs = append(globs, escapeSpecialGlobCharsLegacy(glob))
		}
	} else {
		// case `foo/`, `foo` => `{baseDir}/**/foo/**`
		if !endingGlobstar {
			glob := filepath.ToSlash(prefix + filepath.Join(baseDir, all, rule, all))
			globs = append(globs, escapeSpecialGlobCharsLegacy(glob))
		}
		// case `foo` => `{baseDir}/**/foo`
		// case `foo/**` => `{baseDir}/**/foo/**` (git semantics off)
		// case `foo/*/**` => `{baseDir}/**/foo/*/**` (git semantics on, rewritten prior)
		if !endingSlash {
			glob := filepath.ToSlash(prefix + filepath.Join(baseDir, all, rule))
			globs = append(globs, escapeSpecialGlobCharsLegacy(glob))
		}
	}
	return globs
}
