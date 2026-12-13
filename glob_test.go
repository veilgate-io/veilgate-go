package veilgate

import "testing"

func TestPathMatcher(t *testing.T) {
	m, err := NewPathMatcher([]string{"/auth/**", "/users/*/card", "/v1/**/secret", "/exact", "/a.b"})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"/auth":                 true,
		"/auth/":                true,
		"/auth/login":           true,
		"/auth/a/b/c?x=1":       true,
		"/authx":                false,
		"/authentication/login": false,
		"/users/7/card":         true,
		"/users//card":          true,
		"/users/7/8/card":       false,
		"/users/7/card/x":       false,
		"/v1/a/b/secret":        true,
		"/v1/secret":            false,
		"/exact":                true,
		"/exact?q=/auth/x":      true,
		"/exact/":               false,
		"/a.b":                  true,
		"/axb":                  false,
		"/public?next=/auth/x":  false,
		"/":                     false,
	}
	for path, want := range cases {
		if got := m.Match(path); got != want {
			t.Errorf("Match(%q) = %v, want %v", path, got, want)
		}
	}
	var none *PathMatcher
	if none.Match("/auth") {
		t.Error("nil matcher matched")
	}
	empty, _ := NewPathMatcher(nil)
	if empty.Match("/auth") {
		t.Error("empty matcher matched")
	}
}
