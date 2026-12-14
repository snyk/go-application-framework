package utils

import (
	"strings"
	"sync"
)

// ruleMarkPrefixes lists the private marks GetRules keeps out of its output. Add a new mark here and
// splitRuleMark strips it and restore puts it back.
var ruleMarkPrefixes = []string{exactGlobPrefix, folderGlobPrefix}

// ruleMarkStore keeps the marks of the globs GetRules returned, so that GetFilteredFiles can apply them to
// the same globs. Marks are keyed by glob string, so call order and duplicates do not matter. The map only grows
// with the distinct globs a filter has returned. Callers receive plain globs, which a plain gitignore matcher reads
// correctly.
type ruleMarkStore struct {
	mu    sync.Mutex
	marks map[string]string // plain glob -> its mark
}

// stripAndRecord returns rules without their marks and records the mark of each marked rule by its plain glob.
// Unmarked rules are returned unchanged and not recorded.
func (s *ruleMarkStore) stripAndRecord(rules []string) []string {
	plain := make([]string, len(rules))

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.marks == nil {
		s.marks = make(map[string]string)
	}
	for i, rule := range rules {
		var mark string
		plain[i], mark = splitRuleMark(rule)
		if mark != "" {
			s.marks[plain[i]] = mark
		}
	}
	return plain
}

// restore puts back the marks recorded for globs. A glob with no record is returned unchanged, but a glob that
// carries a mark without a record is dropped: GetRules never returns one, so it matches nothing, as a comment did.
func (s *ruleMarkStore) restore(globs []string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	restored := make([]string, 0, len(globs))
	for _, glob := range globs {
		if _, mark := splitRuleMark(glob); mark != "" {
			continue
		}
		restored = append(restored, withRuleMark(glob, s.marks[glob]))
	}
	return restored
}

// splitRuleMark returns glob without its mark and the mark it had. An outer gitignore prefix stays on the plain glob.
// A folder-only glob gets a trailing "/", which a plain gitignore matcher reads as folders only. An exact glob never
// ends in "/" (see exactRuleGlobs), so the "/" keeps the two twins of one rule apart.
func splitRuleMark(glob string) (plain, mark string) {
	outer, inner := "", glob
	if rest, ok := strings.CutPrefix(glob, gitIgnoreGlobPrefix); ok {
		outer, inner = gitIgnoreGlobPrefix, rest
	}
	for _, prefix := range ruleMarkPrefixes {
		if rest, ok := strings.CutPrefix(inner, prefix); ok {
			if prefix == folderGlobPrefix {
				rest += "/"
			}
			return outer + rest, prefix
		}
	}
	return glob, ""
}

// withRuleMark is the inverse of splitRuleMark: the mark goes inside an outer gitignore prefix. A folder-only
// glob loses the trailing "/" that splitRuleMark added.
func withRuleMark(plain, mark string) string {
	if mark == "" {
		return plain
	}
	outer, inner := "", plain
	if rest, ok := strings.CutPrefix(plain, gitIgnoreGlobPrefix); ok {
		outer, inner = gitIgnoreGlobPrefix, rest
	}
	if mark == folderGlobPrefix {
		trimmed, ok := strings.CutSuffix(inner, "/")
		if !ok {
			return plain
		}
		inner = trimmed
	}
	return outer + mark + inner
}
