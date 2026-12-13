package veilgate_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	veilgate "github.com/veilgate-io/veilgate-go"
	"github.com/veilgate-io/veilgate-go/internal/testclient"
)

const token = "test-token-0123456789abcdef"

// app is an ordinary net/http application that knows nothing about the tunnel.
func app() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/echo", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"abc"`)
		w.Header().Set("X-App", "yes")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"method": r.Method, "path": r.URL.Path, "query": r.URL.RawQuery, "uri": r.RequestURI,
			"auth": r.Header.Get("Authorization"), "contentType": r.Header.Get("Content-Type"),
			"contentLength": r.ContentLength, "session": r.Header.Get("X-Tunnel-Id"),
			"host": r.Host, "body": string(body), "tunnelled": veilgate.Tunnelled(r),
		})
	})
	mux.HandleFunc("/text", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, "plain <text> & more")
	})
	mux.HandleFunc("/empty", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"token":"secret"}`)
	})
	mux.HandleFunc("/public", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"public":true}`) })
	return mux
}

func serve(t *testing.T, o veilgate.Options) *httptest.Server {
	t.Helper()
	if o.Token == "" && (o.Enabled == nil || *o.Enabled) {
		o.Token = token
	}
	srv := httptest.NewServer(veilgate.Middleware(o)(app()))
	t.Cleanup(srv.Close)
	return srv
}

func connect(t *testing.T, srv *httptest.Server, suites ...string) *testclient.Client {
	t.Helper()
	c := &testclient.Client{BaseURL: srv.URL, Token: token, Suites: suites}
	res, err := c.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != http.StatusOK {
		t.Fatalf("hello: %d %s", res.Status, res.Body)
	}
	return c
}

func wantStatus(t *testing.T, err error, status int, code string) {
	t.Helper()
	var se *testclient.StatusError
	if !errors.As(err, &se) {
		t.Fatalf("want %d %s, got %v", status, code, err)
	}
	if se.Response.Status != status || se.Response.JSON["error"] != code {
		t.Fatalf("want %d %s, got %d %s", status, code, se.Response.Status, se.Response.Body)
	}
}

func decode(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("not a JSON object: %q", raw)
	}
	return m
}

func TestHappyPathBothSuites(t *testing.T) {
	srv := serve(t, veilgate.Options{})
	for _, suite := range []string{veilgate.SuiteHybrid768, veilgate.SuiteHybrid1024} {
		t.Run(suite, func(t *testing.T) {
			c := connect(t, srv, suite)
			if raw, _ := base64.RawURLEncoding.DecodeString(c.SID); len(raw) != 16 {
				t.Fatalf("sid %q is not 16 bytes of base64url", c.SID)
			}
			in, err := c.Call(testclient.Message{
				M: "post", P: "/api/echo?x=1&y=%20z",
				B: map[string]any{"hello": "세계", "n": 42},
				H: map[string]string{"Authorization": "Bearer abc", "Host": "evil.example", "Content-Length": "999"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if in.Status != http.StatusOK {
				t.Fatalf("inner status %d", in.Status)
			}
			got := decode(t, in.Body)
			want := map[string]any{
				"method": "POST", "path": "/api/echo", "query": "x=1&y=%20z", "uri": "/api/echo?x=1&y=%20z",
				"auth": "Bearer abc", "contentType": "application/json", "session": "", "tunnelled": true,
				"body": `{"hello":"세계","n":42}`, "contentLength": float64(len(`{"hello":"세계","n":42}`)),
				"host": strings.TrimPrefix(srv.URL, "http://"),
			}
			for k, v := range want {
				if got[k] != v {
					t.Errorf("%s = %#v, want %#v", k, got[k], v)
				}
			}
			h := in.Outer.Header
			if h.Get("Content-Type") != "application/octet-stream" || h.Get("Cache-Control") != "no-store" {
				t.Errorf("outer headers: %v", h)
			}
			if h.Get("ETag") != "" {
				t.Error("the application's ETag leaked onto the record")
			}
			if h.Get("X-App") != "" {
				t.Error("an application response header is visible on the outer response")
			}
			if in.Headers["x-app"] != "yes" || in.Headers["etag"] == nil {
				t.Errorf("application response headers should travel inside the record: %v", in.Headers)
			}
		})
	}
}

func TestBodiesAndStatuses(t *testing.T) {
	srv := serve(t, veilgate.Options{})
	c := connect(t, srv)

	in, err := c.Call(testclient.Message{P: "/text"}) // method defaults to GET
	if err != nil {
		t.Fatal(err)
	}
	if in.Status != http.StatusTeapot || string(in.Body) != `"plain <text> & more"` {
		t.Fatalf("non-JSON body: %d %s", in.Status, in.Body)
	}
	in, err = c.Call(testclient.Message{M: "DELETE", P: "/empty"})
	if err != nil {
		t.Fatal(err)
	}
	if in.Status != http.StatusNoContent || in.Body != nil {
		t.Fatalf("empty body: %d %q", in.Status, in.Body)
	}
	in, err = c.Call(testclient.Message{M: "GET", P: "/nowhere"})
	if err != nil {
		t.Fatal(err)
	}
	if in.Status != http.StatusNotFound {
		t.Fatalf("a missing route must answer inside the tunnel, got %d", in.Status)
	}
	// A GET without a body reaches the application without a body or content type.
	in, err = c.Call(testclient.Message{M: "GET", P: "/api/echo"})
	if err != nil {
		t.Fatal(err)
	}
	if got := decode(t, in.Body); got["body"] != "" || got["contentType"] != "" || got["contentLength"] != float64(0) {
		t.Fatalf("bodyless request: %v", got)
	}
}

func TestInvalidInnerRequestAnswersInsideTheTunnel(t *testing.T) {
	srv := serve(t, veilgate.Options{})
	c := connect(t, srv)
	for name, msg := range map[string]any{
		"scheme-relative path": testclient.Message{M: "GET", P: "//evil.example/x"},
		"relative path":        testclient.Message{M: "GET", P: "api/echo"},
		"unknown method":       testclient.Message{M: "TRACE", P: "/api/echo"},
		"missing path":         map[string]any{"m": "GET"},
		"not an object":        "hello",
		"null":                 nil,
	} {
		counter, record, err := c.Seal(msg)
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.Post(record)
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != http.StatusOK {
			t.Fatalf("%s: outer status %d %s", name, res.Status, res.Body)
		}
		in, err := c.Open(counter, res.Body)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if in.Status != http.StatusBadRequest || decode(t, in.Body)["error"] != "bad_request" {
			t.Fatalf("%s: inner %d %s", name, in.Status, in.Body)
		}
	}
}

func TestResponseIsBoundToItsRequest(t *testing.T) {
	srv := serve(t, veilgate.Options{})
	c := connect(t, srv)
	c1, r1, _ := c.Seal(testclient.Message{P: "/public"})
	c2, r2, _ := c.Seal(testclient.Message{P: "/text"})
	res1, _ := c.Post(r1)
	res2, _ := c.Post(r2)
	if _, err := c.Open(c1, res2.Body); err == nil {
		t.Fatal("a response opened against another request's counter")
	}
	if _, err := c.Open(c2, res2.Body); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(c1, res1.Body); err != nil {
		t.Fatal(err)
	}
	// Server counters are 1, 2, ... per session.
	if n, _ := veilgate.RecordCounter(res1.Body); n != 1 {
		t.Fatalf("first response counter %d", n)
	}
	if n, _ := veilgate.RecordCounter(res2.Body); n != 2 {
		t.Fatalf("second response counter %d", n)
	}
}

func TestReplayIs409(t *testing.T) {
	srv := serve(t, veilgate.Options{})
	c := connect(t, srv)
	_, record, _ := c.Seal(testclient.Message{P: "/public"})
	if res, _ := c.Post(record); res.Status != http.StatusOK {
		t.Fatalf("first send: %d", res.Status)
	}
	res, _ := c.Post(record)
	if res.Status != http.StatusConflict || res.JSON["error"] != "pq_replay" {
		t.Fatalf("replay: %d %s", res.Status, res.Body)
	}
	if res.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("error content type %q", res.Header.Get("Content-Type"))
	}
	if _, err := c.Call(testclient.Message{P: "/public"}); err != nil { // the session is still good
		t.Fatal(err)
	}
}

func TestBadTokenIs401AndBurnsTheSession(t *testing.T) {
	srv := serve(t, veilgate.Options{})
	c := &testclient.Client{BaseURL: srv.URL, Token: "not-the-token"}
	// The handshake is sealed with the token: without it there is no session at all.
	res, err := c.Hello()
	if err != nil || res.Status != http.StatusUnauthorized || res.JSON["error"] != "unauthorized" {
		t.Fatalf("a handshake with the wrong token: %v %v", res, err)
	}
	if c.SID != "" {
		t.Fatal("no session should have been issued")
	}
}

func TestTamperingKeepsAnAuthenticatedSession(t *testing.T) {
	srv := serve(t, veilgate.Options{})
	c := connect(t, srv)
	if _, err := c.Call(testclient.Message{P: "/public"}); err != nil {
		t.Fatal(err)
	}
	_, record, _ := c.Seal(testclient.Message{P: "/public"})
	record[len(record)-1] ^= 1
	res, _ := c.Post(record)
	if res.Status != http.StatusUnauthorized || res.JSON["error"] != "unauthorized" {
		t.Fatalf("tampered record: %d %s", res.Status, res.Body)
	}
	if _, err := c.Call(testclient.Message{P: "/public"}); err != nil {
		t.Fatalf("an authenticated session must survive a forged record: %v", err)
	}
}

func TestSessionErrors(t *testing.T) {
	srv := serve(t, veilgate.Options{MaxBodySize: 256})
	c := connect(t, srv)
	good := c.SID

	c.SID = "AAAAAAAAAAAAAAAAAAAAAA"
	_, err := c.Call(testclient.Message{P: "/public"})
	wantStatus(t, err, http.StatusUnauthorized, "pq_session")
	c.SID = ""
	_, err = c.Call(testclient.Message{P: "/public"})
	wantStatus(t, err, http.StatusUnauthorized, "pq_session")

	c.SID = good
	res, _ := c.Post([]byte("short"))
	if res.Status != http.StatusBadRequest || res.JSON["error"] != "bad_request" {
		t.Fatalf("short record: %d %s", res.Status, res.Body)
	}
	res, _ = c.Post(make([]byte, 256+veilgate.MinRecord+1))
	if res.Status != http.StatusRequestEntityTooLarge || res.JSON["error"] != "too_large" {
		t.Fatalf("oversized record: %d %s", res.Status, res.Body)
	}
	_, err = c.Call(testclient.Message{M: "POST", P: "/api/echo", B: strings.Repeat("x", 300)})
	wantStatus(t, err, http.StatusRequestEntityTooLarge, "too_large")

	get, err := http.Get(srv.URL + "/pq/call")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(get.Body)
	get.Body.Close()
	if get.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(string(body), "method_not_allowed") {
		t.Fatalf("GET /pq/call: %d %s", get.StatusCode, body)
	}
}

func postJSON(t *testing.T, url, body string) (int, map[string]any) {
	t.Helper()
	res, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return res.StatusCode, m
}

// postSealed sends a handshake body inside the envelope of the given token and opens the answer
// when it is sealed (200, 426).
func postSealed(t *testing.T, url, tok, body string) (int, map[string]any) {
	t.Helper()
	keys, err := veilgate.DeriveEnvelopeKeys(tok)
	if err != nil {
		t.Fatal(err)
	}
	request, err := veilgate.SealEnvelope(keys.C2S, veilgate.EnvelopeRequestAAD(), []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Post(url, "application/octet-stream", bytes.NewReader(request))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode == http.StatusOK || res.StatusCode == http.StatusUpgradeRequired {
		if raw, err = veilgate.OpenEnvelope(keys.S2C, veilgate.EnvelopeResponseAAD(request), raw); err != nil {
			t.Fatalf("the handshake answer does not open: %v", err)
		}
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return res.StatusCode, m
}

func TestHelloRejectsMalformedRequests(t *testing.T) {
	srv := serve(t, veilgate.Options{})
	kp, _ := veilgate.SuiteByID(veilgate.SuiteHybrid1024).GenerateKeyPair()
	wrongSuiteKey := base64.StdEncoding.EncodeToString(kp.PublicKey())
	for name, body := range map[string]string{
		"not json":         "{",
		"null":             "null",
		"array":            "[]",
		"wrong version":    `{"v":1,"suites":["hybrid-768"],"pk":""}`,
		"version string":   `{"v":"2","suites":["hybrid-768"],"pk":""}`,
		"no suites":        `{"v":2,"pk":""}`,
		"empty pk":         `{"v":2,"suites":["hybrid-768"],"pk":""}`,
		"pk not a string":  `{"v":2,"suites":["hybrid-768"],"pk":7}`,
		"pk of other size": `{"v":2,"suites":["hybrid-768"],"pk":"` + wrongSuiteKey + `"}`,
	} {
		if status, m := postSealed(t, srv.URL+"/pq/open", token, body); status != http.StatusBadRequest || m["error"] != "bad_request" {
			t.Errorf("%s: %d %v", name, status, m)
		}
	}
	// Shorter than an envelope: malformed. A full-length body that does not open: not our token.
	if status, m := postJSON(t, srv.URL+"/pq/open", `{"v":2}`); status != http.StatusBadRequest || m["error"] != "bad_request" {
		t.Errorf("a body too short to be an envelope: %d %v", status, m)
	}
	if status, m := postJSON(t, srv.URL+"/pq/open", `{"v":2,"suites":["hybrid-768"],"pk":""}`); status != http.StatusUnauthorized || m["error"] != "unauthorized" {
		t.Errorf("a plaintext handshake: %d %v", status, m)
	}
	status, m := postSealed(t, srv.URL+"/pq/open", token, `{"v":2,"suites":["rot13"],"pk":""}`)
	if status != http.StatusUpgradeRequired || m["error"] != "suite_required" || m["suite"] != veilgate.SuiteHybrid768 {
		t.Errorf("unknown suite: %d %v", status, m)
	}
	big := `{"v":2,"suites":["hybrid-768"],"pk":"` + strings.Repeat("A", veilgate.MaxHelloBytes) + `"}`
	if status, m := postSealed(t, srv.URL+"/pq/open", token, big); status != http.StatusRequestEntityTooLarge || m["error"] != "too_large" {
		t.Errorf("oversized hello: %d %v", status, m)
	}
}

func TestLockoutIs429(t *testing.T) {
	srv := serve(t, veilgate.Options{Lockout: veilgate.Lockout{MaxFailures: 3}})
	good := connect(t, srv)
	if _, err := good.Call(testclient.Message{P: "/public"}); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		bad := &testclient.Client{BaseURL: srv.URL, Token: "guess"}
		if res, err := bad.Hello(); err != nil || res.Status != http.StatusUnauthorized || res.JSON["error"] != "unauthorized" {
			t.Fatalf("hello %d: %v %v", i, res, err)
		}
	}
	// The address is locked: no handshake, and no calls even on a good session.
	res, err := (&testclient.Client{BaseURL: srv.URL, Token: token}).Hello()
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != http.StatusTooManyRequests || res.JSON["error"] != "locked" {
		t.Fatalf("hello while locked: %d %s", res.Status, res.Body)
	}
	_, err = good.Call(testclient.Message{P: "/public"})
	wantStatus(t, err, http.StatusTooManyRequests, "locked")
}

func TestLockoutIsPerClientAndCanBeDisabled(t *testing.T) {
	key := func(r *http.Request) string { return r.Header.Get("Origin") }
	srv := serve(t, veilgate.Options{Lockout: veilgate.Lockout{MaxFailures: 1}, ClientKey: key})
	bad := &testclient.Client{BaseURL: srv.URL, Token: "guess", Origin: "https://a.example"}
	if res, _ := bad.Hello(); res.Status != http.StatusUnauthorized {
		t.Fatalf("a wrong token should be refused, got %d", res.Status)
	}
	if res, _ := bad.Hello(); res.Status != http.StatusTooManyRequests {
		t.Fatalf("client a should be locked, got %d", res.Status)
	}
	other := &testclient.Client{BaseURL: srv.URL, Token: token, Origin: "https://b.example"}
	if res, _ := other.Hello(); res.Status != http.StatusOK {
		t.Fatalf("client b should not be locked, got %d", res.Status)
	}

	off := serve(t, veilgate.Options{Lockout: veilgate.Lockout{MaxFailures: -1}})
	for range 15 {
		c := &testclient.Client{BaseURL: off.URL, Token: "guess"}
		if res, _ := c.Hello(); res.Status != http.StatusUnauthorized {
			t.Fatalf("with the lockout off a wrong token is still just refused, got %d", res.Status)
		}
	}
}

func TestMinLevelRenegotiationIs426(t *testing.T) {
	srv := serve(t, veilgate.Options{MinLevel: 5})
	for _, offered := range [][]string{
		{veilgate.SuiteHybrid768},                           // nothing acceptable
		{veilgate.SuiteHybrid768, veilgate.SuiteHybrid1024}, // acceptable, but the key sent is for 768
	} {
		res, err := (&testclient.Client{BaseURL: srv.URL, Token: token, Suites: offered}).Hello()
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != http.StatusUpgradeRequired || res.JSON["error"] != "suite_required" || res.JSON["suite"] != veilgate.SuiteHybrid1024 {
			t.Fatalf("offered %v: %d %s", offered, res.Status, res.Body)
		}
	}
	// The client moves the required suite to the front and sends that suite's key.
	c := connect(t, srv, veilgate.SuiteHybrid1024, veilgate.SuiteHybrid768)
	if _, err := c.Call(testclient.Message{P: "/public"}); err != nil {
		t.Fatal(err)
	}
	if _, err := veilgate.New(veilgate.Options{Token: token, MinLevel: 6}); err == nil {
		t.Fatal("MinLevel 6 excludes every suite and must be refused")
	}
}

func TestProtectedPathsAre403InPlaintext(t *testing.T) {
	srv := serve(t, veilgate.Options{ProtectedPaths: []string{"/auth/**"}})
	get := func(path string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
		req.URL.Opaque = path // send the path exactly as written
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}
	for _, path := range []string{"/auth/login", "/auth", "/auth/login?x=1", "/auth%2Flogin", "/%61uth/login", "/public/../auth/login"} {
		if status, body := get(path); status != http.StatusForbidden || body != "" {
			t.Errorf("plaintext %s: %d %s", path, status, body)
		}
	}
	if status, body := get("/public"); status != http.StatusOK || !strings.Contains(body, "public") {
		t.Errorf("unprotected path: %d %s", status, body)
	}
	c := connect(t, srv)
	in, err := c.Call(testclient.Message{M: "POST", P: "/auth/login"})
	if err != nil {
		t.Fatal(err)
	}
	if in.Status != http.StatusOK || decode(t, in.Body)["token"] != "secret" {
		t.Fatalf("tunnelled call to a protected path: %d %s", in.Status, in.Body)
	}
}

func TestCORS(t *testing.T) {
	srv := serve(t, veilgate.Options{CORS: veilgate.CORS{AllowedOrigins: []string{"https://app.example"}, AllowCredentials: true}})
	preflight := func(origin string) *http.Response {
		req, _ := http.NewRequest(http.MethodOptions, srv.URL+"/pq/call", nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", "POST")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	res := preflight("https://app.example")
	want := map[string]string{
		"Access-Control-Allow-Origin": "https://app.example", "Access-Control-Allow-Credentials": "true", "Vary": "Origin",
		"Access-Control-Allow-Methods": "POST", "Access-Control-Allow-Headers": "Content-Type", "Access-Control-Max-Age": "600",
	}
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("preflight status %d", res.StatusCode)
	}
	for k, v := range want {
		if res.Header.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, res.Header.Get(k), v)
		}
	}
	res = preflight("https://other.example")
	if res.StatusCode != http.StatusNoContent || res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("foreign origin: %d %v", res.StatusCode, res.Header)
	}

	// Handshake, sealed answers and errors all carry the CORS headers.
	c := &testclient.Client{BaseURL: srv.URL, Token: token, Origin: "https://app.example"}
	hello, err := c.Hello()
	if err != nil || hello.Header.Get("Access-Control-Allow-Origin") != "https://app.example" {
		t.Fatalf("hello CORS: %v %v", err, hello.Header)
	}
	in, err := c.Call(testclient.Message{P: "/public"})
	if err != nil || in.Outer.Header.Get("Access-Control-Allow-Origin") != "https://app.example" {
		t.Fatalf("call CORS: %v", err)
	}
	c.SID = "unknown"
	_, err = c.Call(testclient.Message{P: "/public"})
	var se *testclient.StatusError
	if !errors.As(err, &se) || se.Response.Header.Get("Access-Control-Allow-Origin") != "https://app.example" {
		t.Fatalf("error CORS: %v", err)
	}

	any := serve(t, veilgate.Options{CORS: veilgate.CORS{AllowedOrigins: []string{"*"}}})
	req, _ := http.NewRequest(http.MethodOptions, any.URL+"/pq/open", nil)
	req.Header.Set("Origin", "https://whoever.example")
	wild, _ := http.DefaultClient.Do(req)
	wild.Body.Close()
	if wild.Header.Get("Access-Control-Allow-Origin") != "*" || wild.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("wildcard: %v", wild.Header)
	}
}

func TestDisabledDoesNothing(t *testing.T) {
	// No token needed when disabled.
	srv := serve(t, veilgate.Options{Enabled: veilgate.Bool(false), ProtectedPaths: []string{"/auth/**"}})
	if status, _ := postJSON(t, srv.URL+"/pq/open", `{"v":1,"suites":["hybrid-768"],"pk":""}`); status != http.StatusNotFound {
		t.Fatalf("/pq/open must fall through to the application (404), got %d", status)
	}
	res, err := http.Post(srv.URL+"/auth/login", "application/json", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("protected paths are not enforced when disabled, got %d", res.StatusCode)
	}
	if _, err := veilgate.New(veilgate.Options{}); err == nil {
		t.Fatal("an enabled engine without a token must be refused")
	}
}

func TestCustomBasePathAndTokenFunc(t *testing.T) {
	e, err := veilgate.New(veilgate.Options{BasePath: "/api/tunnel/", TokenFunc: func(context.Context) (string, error) { return token, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if e.OpenPath() != "/api/tunnel/open" || e.CallPath() != "/api/tunnel/call" {
		t.Fatalf("paths: %s %s", e.OpenPath(), e.CallPath())
	}
	srv := httptest.NewServer(e.Middleware(app()))
	defer srv.Close()
	c := &testclient.Client{BaseURL: srv.URL, BasePath: "/api/tunnel", Token: token}
	if res, err := c.Hello(); err != nil || res.Status != http.StatusOK {
		t.Fatalf("hello: %v", err)
	}
	if _, err := c.Call(testclient.Message{P: "/public"}); err != nil {
		t.Fatal(err)
	}
	if status, _ := postJSON(t, srv.URL+"/pq/open", "{}"); status != http.StatusNotFound {
		t.Fatalf("default path must not exist, got %d", status)
	}
}

// TestCustomHandshakeProfile drives a fully non-default profile end to end: custom endpoint
// paths, a custom session header and every handshake member renamed. Client and server agree,
// so both a 426 renegotiation and a happy-path round trip succeed, while a default-named
// handshake and the default path are rejected.
func TestCustomHandshakeProfile(t *testing.T) {
	fields := veilgate.Fields{V: "ver", Suites: "offer", Suite: "chosen", Pk: "key", Sid: "session", Ct: "cipher"}
	srv := serve(t, veilgate.Options{
		MinLevel:      5,
		OpenPath:      "/x/start",
		CallPath:      "/x/go",
		SessionHeader: "X-Tunnel-Id",
		Fields:        fields,
	})
	profile := func(suites ...string) *testclient.Client {
		return &testclient.Client{
			BaseURL: srv.URL, Token: token, Suites: suites,
			OpenPath: "/x/start", CallPath: "/x/go", SessionHeader: "X-Tunnel-Id", Fields: fields,
		}
	}

	// 426 renegotiation: hybrid-768 is below MinLevel 5; the required suite comes back under the
	// configured member name, not the default "suite".
	res, err := profile(veilgate.SuiteHybrid768).Hello()
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != http.StatusUpgradeRequired || res.JSON["error"] != "suite_required" || res.JSON["chosen"] != veilgate.SuiteHybrid1024 {
		t.Fatalf("426 with custom names: %d %s", res.Status, res.Body)
	}
	if _, ok := res.JSON["suite"]; ok {
		t.Fatal("the 426 body used the default member name 'suite'")
	}

	// Happy path after moving the required suite to the front of the offer.
	c := profile(veilgate.SuiteHybrid1024, veilgate.SuiteHybrid768)
	hello, err := c.Hello()
	if err != nil || hello.Status != http.StatusOK {
		t.Fatalf("hello: %v %s", err, hello.Body)
	}
	for _, def := range []string{"v", "suite", "sid", "ct"} {
		if _, ok := hello.JSON[def]; ok {
			t.Fatalf("handshake response used the default member %q", def)
		}
	}
	for _, custom := range []string{"ver", "chosen", "session", "cipher"} {
		if _, ok := hello.JSON[custom]; !ok {
			t.Fatalf("handshake response is missing the configured member %q", custom)
		}
	}
	in, err := c.Call(testclient.Message{M: "POST", P: "/api/echo", B: map[string]any{"hi": "there"}})
	if err != nil {
		t.Fatal(err)
	}
	if in.Status != http.StatusOK {
		t.Fatalf("inner status %d", in.Status)
	}
	if got := decode(t, in.Body); got["path"] != "/api/echo" || got["body"] != `{"hi":"there"}` || got["tunnelled"] != true {
		t.Fatalf("round trip: %v", got)
	}

	// The custom server rejects a default-named handshake (it looks for "ver", not "v").
	if status, m := postSealed(t, srv.URL+"/pq/x/start", token, `{"v":2,"suites":["hybrid-1024"],"pk":""}`); status != http.StatusBadRequest || m["error"] != "bad_request" {
		t.Fatalf("default-named handshake should be bad_request: %d %v", status, m)
	}
	// And the renamed default open path does not exist on this server.
	if status, _ := postJSON(t, srv.URL+"/pq/open", "{}"); status != http.StatusNotFound {
		t.Fatalf("default open path must not exist, got %d", status)
	}
}
