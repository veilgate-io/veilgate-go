package veilgate

import (
	"regexp"
	"strings"
)

// Path patterns, identical to @veilgate-io/core:
//
//	/auth/**        the path /auth and everything below it
//	/users/*/card   '*' is exactly one path segment
//	**              anywhere else: any run of characters, slashes included
func compileGlob(pattern string) (*regexp.Regexp, error) {
	tail := ""
	if strings.HasSuffix(pattern, "/**") {
		pattern = strings.TrimSuffix(pattern, "/**")
		tail = "(?:/.*)?"
	}
	deep := strings.Split(pattern, "**")
	for i, part := range deep {
		segs := strings.Split(part, "*")
		for j, s := range segs {
			segs[j] = regexp.QuoteMeta(s)
		}
		deep[i] = strings.Join(segs, "[^/]*")
	}
	return regexp.Compile("^" + strings.Join(deep, ".*") + tail + "$")
}

// PathMatcher reports whether a path matches any of the patterns. The query string is ignored.
type PathMatcher struct{ compiled []*regexp.Regexp }

// NewPathMatcher compiles the patterns.
func NewPathMatcher(patterns []string) (*PathMatcher, error) {
	m := &PathMatcher{}
	for _, p := range patterns {
		re, err := compileGlob(p)
		if err != nil {
			return nil, err
		}
		m.compiled = append(m.compiled, re)
	}
	return m, nil
}

// Match reports whether path (with or without a query string) matches a pattern.
func (m *PathMatcher) Match(path string) bool {
	if m == nil {
		return false
	}
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	for _, re := range m.compiled {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}
