package utils

import (
	"strings"
	"sync"
)

// ruleMarkPrefixes lists the private marks GetRules keeps out of its output. Add a new mark here and
// splitRuleMark strips it and restore puts it back.
var ruleMarkPrefixes = []string{exactGlobPrefix, folderGlobPrefix}

// ruleMarkStore keeps the marks of the globs GetRules returned, so that GetFilteredFiles can apply them to
// the same globs. Callers receive plain globs, which a plain gitignore matcher reads correctly.
type ruleMarkStore struct {
	mu    sync.Mutex
	marks map[string][]string // plain glob -> marks of its occurrences in the order GetRules returned them
}

// stripAndRecord returns rules without their marks, and records the marks of each occurrence by plain glob.
// A later call for the same glob replaces its marks.
func (s *ruleMarkStore) stripAndRecord(rules []string) []string {
	plain := make([]string, len(rules))
	occurrenceMarks := make(map[string][]string)
	for i, rule := range rules {
		var mark string
		plain[i], mark = splitRuleMark(rule)
		occurrenceMarks[plain[i]] = append(occurrenceMarks[plain[i]], mark)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.marks == nil {
		s.marks = make(map[string][]string)
	}
	for glob, marks := range occurrenceMarks {
		s.marks[glob] = marks
	}
	return plain
}

// restore puts back the marks recorded for globs. The k-th occurrence of a glob gets the k-th recorded mark, or the
// last one when there are fewer. A glob with no record is returned unchanged.
func (s *ruleMarkStore) restore(globs []string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	restored := make([]string, len(globs))
	seen := make(map[string]int)
	for i, glob := range globs {
		marks, ok := s.marks[glob]
		if !ok {
			restored[i] = glob
			continue
		}
		k := min(seen[glob], len(marks)-1)
		seen[glob]++
		restored[i] = withRuleMark(glob, marks[k])
	}
	return restored
}

// splitRuleMark returns glob without its mark and the mark it had. An outer gitignore prefix stays on the plain glob.
func splitRuleMark(glob string) (plain, mark string) {
	outer, inner := "", glob
	if rest, ok := strings.CutPrefix(glob, gitIgnoreGlobPrefix); ok {
		outer, inner = gitIgnoreGlobPrefix, rest
	}
	for _, prefix := range ruleMarkPrefixes {
		if rest, ok := strings.CutPrefix(inner, prefix); ok {
			return outer + rest, prefix
		}
	}
	return glob, ""
}

// withRuleMark is the inverse of splitRuleMark: the mark goes inside an outer gitignore prefix.
func withRuleMark(plain, mark string) string {
	if mark == "" {
		return plain
	}
	outer, inner := "", plain
	if rest, ok := strings.CutPrefix(plain, gitIgnoreGlobPrefix); ok {
		outer, inner = gitIgnoreGlobPrefix, rest
	}
	return outer + mark + inner
}
