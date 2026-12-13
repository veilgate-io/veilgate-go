package veilgate_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	veilgate "github.com/veilgate-io/veilgate-go"
	"github.com/veilgate-io/veilgate-go/internal/testclient"
)

func featureServer(t *testing.T, o veilgate.Options) *httptest.Server {
	t.Helper()
	if o.Token == "" {
		o.Token = "current-token"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "sid=cookie-secret-123; HttpOnly")
		w.Header().Set("X-Request-Id", "req-7f3a")
		w.Header().Add("X-Multi", "a")
		w.Header().Add("X-Multi", "b")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/size", func(w http.ResponseWriter, r *http.Request) {
		n := len(r.URL.Query().Get("pad"))
		_, _ = w.Write([]byte(`{"data":"` + strings.Repeat("x", n) + `"}`))
	})
	srv := httptest.NewServer(veilgate.Middleware(o)(mux))
	t.Cleanup(srv.Close)
	return srv
}

func hello(t *testing.T, srv *httptest.Server, token string) *testclient.Client {
	t.Helper()
	c := &testclient.Client{BaseURL: srv.URL, Token: token}
	if res, err := c.Hello(); err != nil || res.Status != http.StatusOK {
		t.Fatalf("hello: %v %v", res, err)
	}
	return c
}

func TestResponseHeadersTravelInsideTheRecord(t *testing.T) {
	srv := featureServer(t, veilgate.Options{})
	c := hello(t, srv, "current-token")
	in, err := c.Call(testclient.Message{P: "/login"})
	if err != nil {
		t.Fatal(err)
	}
	if in.Status != http.StatusCreated || in.Headers["x-request-id"] != "req-7f3a" || in.Headers["content-type"] != "application/json" {
		t.Errorf("inner: %d %v", in.Status, in.Headers)
	}
	if multi, _ := in.Headers["x-multi"].([]any); len(multi) != 2 {
		t.Errorf("x-multi = %v", in.Headers["x-multi"])
	}
	if in.Headers["set-cookie"] != nil {
		t.Error("the cookie should stay on the outer response by default")
	}
	h := in.Outer.Header
	if !strings.HasPrefix(h.Get("Set-Cookie"), "sid=cookie-secret-123") || h.Get("X-Request-Id") != "" || h.Get("X-Multi") != "" {
		t.Errorf("outer headers: %v", h)
	}
	if strings.Contains(string(in.Outer.Body), "req-7f3a") {
		t.Error("a response header is readable in the record")
	}

	// With no outer headers the cookie travels inside too.
	inside := featureServer(t, veilgate.Options{OuterHeaders: []string{}})
	c = hello(t, inside, "current-token")
	if in, err = c.Call(testclient.Message{P: "/login"}); err != nil {
		t.Fatal(err)
	}
	if in.Headers["set-cookie"] != "sid=cookie-secret-123; HttpOnly" || in.Outer.Header.Get("Set-Cookie") != "" {
		t.Errorf("inner %v outer %v", in.Headers, in.Outer.Header)
	}
}

func TestResponsePadding(t *testing.T) {
	srv := featureServer(t, veilgate.Options{})
	c := hello(t, srv, "current-token")
	for _, n := range []int{1, 20, 60} {
		in, err := c.Call(testclient.Message{P: "/size?pad=" + strings.Repeat("a", n)})
		if err != nil {
			t.Fatal(err)
		}
		if len(in.Outer.Body) != 8+256+16 {
			t.Errorf("n=%d: record of %d bytes", n, len(in.Outer.Body))
		}
	}
	off := featureServer(t, veilgate.Options{Pad: -1})
	c = hello(t, off, "current-token")
	a, _ := c.Call(testclient.Message{P: "/size?pad=a"})
	b, _ := c.Call(testclient.Message{P: "/size?pad=aaaaaaaaa"})
	if a == nil || b == nil || len(b.Outer.Body)-len(a.Outer.Body) != 8 {
		t.Error("with padding off a record should have its natural length")
	}
}

func TestTokenRotation(t *testing.T) {
	srv := featureServer(t, veilgate.Options{PreviousTokens: []string{"old-token"}})
	for _, token := range []string{"current-token", "old-token"} {
		c := hello(t, srv, token)
		for i := 0; i < 3; i++ {
			if in, err := c.Call(testclient.Message{P: "/size"}); err != nil || in.Status != http.StatusOK {
				t.Fatalf("%s call %d: %v", token, i, err)
			}
		}
	}
	c := hello(t, srv, "retired-long-ago")
	for i, want := range []string{"unauthorized", "pq_session"} { // the second: every pending key set was burned
		_, record, _ := c.Seal(testclient.Message{P: "/size"})
		res, err := c.Post(record)
		if err != nil || res.Status != http.StatusUnauthorized || res.JSON["error"] != want {
			t.Fatalf("attempt %d: %v %v", i, res, err)
		}
	}
}

func TestHandshakeLimit(t *testing.T) {
	srv := featureServer(t, veilgate.Options{HandshakeLimit: veilgate.HandshakeLimit{Max: 3}})
	served := hello(t, srv, "current-token")
	hello(t, srv, "current-token")
	hello(t, srv, "current-token")
	c := &testclient.Client{BaseURL: srv.URL, Token: "current-token"}
	res, err := c.Hello()
	if err != nil || res.Status != http.StatusTooManyRequests || res.JSON["error"] != "rate_limited" {
		t.Fatalf("fourth handshake: %v %v", res, err)
	}
	if in, err := served.Call(testclient.Message{P: "/size"}); err != nil || in.Status != http.StatusOK {
		t.Fatalf("an existing session should keep working: %v", err)
	}
}
