package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	veilgate "github.com/veilgate-io/veilgate-go"
	"github.com/veilgate-io/veilgate-go/internal/testclient"
)

const (
	token          = "proxy-token-0123456789abcdef"
	internalSecret = "internal-secret-value"
)

// seen is what the fake upstream received.
type seen struct {
	Method, URI, Host, Body string
	Header                  http.Header
	ContentLength           int64
}

type upstream struct {
	*httptest.Server
	mu   sync.Mutex
	last *seen
}

func (u *upstream) take() *seen {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := u.last
	u.last = nil
	return s
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.last = &seen{Method: r.Method, URI: r.RequestURI, Host: r.Host, Body: string(body), Header: r.Header.Clone(), ContentLength: r.ContentLength}
		u.mu.Unlock()
		switch r.URL.Path {
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Upstream", "1")
			w.Header().Set("Set-Cookie", "sid=1; HttpOnly")
			w.Header().Set("Keep-Alive", "timeout=5")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{ "ok": true, "list": [1, 2] }`)
		case "/html":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, "<h1>not json</h1>")
		case "/redirect":
			http.Redirect(w, r, "/json", http.StatusFound)
		case "/big":
			_, _ = io.WriteString(w, strings.Repeat("x", 5000))
		case "/slow":
			select {
			case <-time.After(3 * time.Second):
			case <-r.Context().Done():
			}
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(u.Close)
	return u
}

func load(t *testing.T, env map[string]string, args ...string) *Config {
	t.Helper()
	cfg, err := Load(args, func(k string) string { return env[k] }, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func start(t *testing.T, env map[string]string) (*httptest.Server, *Proxy) {
	t.Helper()
	if _, ok := env["VEILGATE_TOKEN"]; !ok {
		env["VEILGATE_TOKEN"] = token
	}
	p, err := New(load(t, env), nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv, p
}

func connect(t *testing.T, srv *httptest.Server) *testclient.Client {
	t.Helper()
	c := &testclient.Client{BaseURL: srv.URL, Token: token}
	res, err := c.Hello()
	if err != nil || res.Status != http.StatusOK {
		t.Fatalf("hello: %v %+v", err, res)
	}
	return c
}

func TestProxyRoundTrip(t *testing.T) {
	up := newUpstream(t)
	srv, _ := start(t, map[string]string{"VEILGATE_UPSTREAM": up.URL, "VEILGATE_INTERNAL_SECRET": internalSecret})
	c := connect(t, srv)

	in, err := c.Call(testclient.Message{
		M: "PUT", P: "/json?a=1&b=two%20words",
		B: map[string]any{"name": "값", "n": 1},
		H: map[string]string{
			"Authorization": "Bearer inner", "X-Custom": "v", "Content-Type": "application/vnd.api+json",
			"X-Veilgate-Internal": "forged", "Connection": "close", "Host": "evil.example",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if in.Status != http.StatusCreated {
		t.Fatalf("inner status %d", in.Status)
	}
	var body struct {
		OK   bool  `json:"ok"`
		List []int `json:"list"`
	}
	if err := json.Unmarshal(in.Body, &body); err != nil || !body.OK || len(body.List) != 2 {
		t.Fatalf("JSON body did not travel as JSON: %s", in.Body)
	}

	got := up.take()
	if got == nil {
		t.Fatal("the upstream saw no request")
	}
	if got.Method != "PUT" || got.URI != "/json?a=1&b=two%20words" {
		t.Errorf("method/URI: %s %s", got.Method, got.URI)
	}
	if got.Body != `{"n":1,"name":"값"}` || got.ContentLength != int64(len(got.Body)) {
		t.Errorf("body %q (content length %d)", got.Body, got.ContentLength)
	}
	for name, want := range map[string]string{
		"Authorization": "Bearer inner", "X-Custom": "v", "Content-Type": "application/vnd.api+json",
		"X-Veilgate-Internal": internalSecret, // the forged value is replaced
		"X-Pq-Session":        "",             // the outer hop's session id is not forwarded
		"X-Forwarded-For":     "127.0.0.1",
	} {
		if got.Header.Get(name) != want {
			t.Errorf("upstream header %s = %q, want %q", name, got.Header.Get(name), want)
		}
	}
	if len(got.Header.Values("X-Veilgate-Internal")) != 1 {
		t.Errorf("internal header sent %d times", len(got.Header.Values("X-Veilgate-Internal")))
	}
	if got.Host != strings.TrimPrefix(srv.URL, "http://") {
		t.Errorf("Host %q: the original host should be preserved", got.Host)
	}

	// Outer response: one opaque record. Upstream headers travel inside it; only the cookie stays
	// outside (a browser stores it from a real header), and hop-by-hop headers go nowhere.
	h := in.Outer.Header
	if h.Get("Content-Type") != "application/octet-stream" || h.Get("X-Upstream") != "" || h.Get("Set-Cookie") == "" {
		t.Errorf("outer headers: %v", h)
	}
	if in.Headers["x-upstream"] != "1" || in.Headers["set-cookie"] != nil {
		t.Errorf("inner headers: %v", in.Headers)
	}
	if h.Get("Keep-Alive") != "" || in.Headers["keep-alive"] != nil {
		t.Error("hop-by-hop response header forwarded")
	}
}

func TestProxyNonJSONBodyStatusAndEmpty(t *testing.T) {
	up := newUpstream(t)
	srv, _ := start(t, map[string]string{"VEILGATE_UPSTREAM": up.URL})
	c := connect(t, srv)

	in, err := c.Call(testclient.Message{M: "GET", P: "/html"})
	if err != nil {
		t.Fatal(err)
	}
	var text string
	if json.Unmarshal(in.Body, &text) != nil || text != "<h1>not json</h1>" || in.Status != http.StatusAccepted {
		t.Fatalf("non-JSON body: %d %s", in.Status, in.Body)
	}
	if got := up.take(); got.Body != "" || got.Header.Get("Content-Type") != "" || got.Header.Get("X-Veilgate-Internal") != "" {
		t.Fatalf("bodyless request, no secret configured: %+v", got)
	}

	in, err = c.Call(testclient.Message{M: "DELETE", P: "/empty"})
	if err != nil || in.Status != http.StatusNoContent || in.Body != nil {
		t.Fatalf("empty response: %v %+v", err, in)
	}
	in, err = c.Call(testclient.Message{M: "GET", P: "/missing"})
	if err != nil || in.Status != http.StatusNotFound {
		t.Fatalf("upstream 404 must travel inside the tunnel: %v %+v", err, in)
	}
	in, err = c.Call(testclient.Message{M: "GET", P: "/redirect"})
	if err != nil || in.Status != http.StatusFound {
		t.Fatalf("redirects are passed on, not followed: %v %+v", err, in)
	}
	if got := up.take(); got.URI != "/redirect" {
		t.Fatalf("the proxy followed the redirect to %s", got.URI)
	}
}

func TestProxyUpstreamPrefixAndHost(t *testing.T) {
	up := newUpstream(t)
	srv, _ := start(t, map[string]string{"VEILGATE_UPSTREAM": up.URL + "/base/", "VEILGATE_PRESERVE_HOST": "false"})
	c := connect(t, srv)
	if _, err := c.Call(testclient.Message{M: "GET", P: "/a%2Fb/c?q=1"}); err != nil {
		t.Fatal(err)
	}
	got := up.take()
	if got.URI != "/base/a%2Fb/c?q=1" {
		t.Errorf("URI %s", got.URI)
	}
	if got.Host != strings.TrimPrefix(up.URL, "http://") {
		t.Errorf("Host %s, want the upstream's", got.Host)
	}
}

func TestProxyUpstreamFailures(t *testing.T) {
	up := newUpstream(t)
	srv, _ := start(t, map[string]string{
		"VEILGATE_UPSTREAM": up.URL, "VEILGATE_MAX_RESPONSE_SIZE": "4096", "VEILGATE_UPSTREAM_TIMEOUT": "300ms",
	})
	c := connect(t, srv)
	expect := func(path string, status int, code string) {
		t.Helper()
		in, err := c.Call(testclient.Message{M: "GET", P: path})
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		var body map[string]string
		_ = json.Unmarshal(in.Body, &body)
		if in.Status != status || body["error"] != code {
			t.Fatalf("%s: %d %s, want %d %s", path, in.Status, in.Body, status, code)
		}
	}
	expect("/big", http.StatusBadGateway, "upstream_too_large")
	expect("/slow", http.StatusGatewayTimeout, "gateway_timeout")
	up.Close()
	expect("/json", http.StatusBadGateway, "bad_gateway")
}

func TestProxyPlainEndpoints(t *testing.T) {
	up := newUpstream(t)
	srv, _ := start(t, map[string]string{"VEILGATE_UPSTREAM": up.URL})
	get := func(path string) (int, string) {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if status, body := get("/healthz"); status != http.StatusOK || body != `{"status":"ok"}` {
		t.Fatalf("healthz: %d %s", status, body)
	}
	// The proxy is not an open relay: plaintext requests never reach the upstream.
	if status, _ := get("/json"); status != http.StatusNotFound {
		t.Fatalf("plaintext /json: %d", status)
	}
	if up.take() != nil {
		t.Fatal("a plaintext request reached the upstream")
	}
}

func TestProxyDisabled(t *testing.T) {
	srv, _ := start(t, map[string]string{"VEILGATE_ENABLED": "false", "VEILGATE_TOKEN": ""})
	res, err := (&testclient.Client{BaseURL: srv.URL, Token: token}).Hello()
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != http.StatusNotFound {
		t.Fatalf("hello on a disabled proxy: %d", res.Status)
	}
	health, err := http.Get(srv.URL + "/healthz")
	if err != nil || health.StatusCode != http.StatusOK {
		t.Fatalf("healthz on a disabled proxy: %v", err)
	}
	health.Body.Close()
}

func TestProxyLockoutUsesTheForwardedClient(t *testing.T) {
	up := newUpstream(t)
	srv, _ := start(t, map[string]string{"VEILGATE_UPSTREAM": up.URL, "VEILGATE_LOCKOUT_MAX_FAILURES": "2"})
	as := func(ip, tok string) *testclient.Client {
		return &testclient.Client{BaseURL: srv.URL, Token: tok, HTTP: &http.Client{Transport: forwardedFor(ip)}}
	}
	for range 2 {
		bad := as("203.0.113.9", "guess")
		if res, err := bad.Hello(); err != nil || res.Status != http.StatusOK {
			t.Fatalf("hello: %v", err)
		}
		_, err := bad.Call(testclient.Message{P: "/json"})
		var se *testclient.StatusError
		if !errors.As(err, &se) || se.Response.Status != http.StatusUnauthorized {
			t.Fatalf("bad token: %v", err)
		}
	}
	if res, _ := as("203.0.113.9", token).Hello(); res.Status != http.StatusTooManyRequests {
		t.Fatalf("the offending client should be locked, got %d", res.Status)
	}
	// Everyone arrives from the same web server (127.0.0.1); other clients must be unaffected.
	if res, _ := as("198.51.100.7", token).Hello(); res.Status != http.StatusOK {
		t.Fatalf("another client behind the same web server is locked: %d", res.Status)
	}
	// A client cannot dodge the lockout by prepending addresses: the web server appends the real one.
	if res, _ := as("1.2.3.4, 203.0.113.9", token).Hello(); res.Status != http.StatusTooManyRequests {
		t.Fatalf("spoofed X-Forwarded-For escaped the lockout: %d", res.Status)
	}
}

// TestProxyCustomHandshakeProfile exercises the env-var wiring of a non-default profile through
// the proxy: renamed endpoints, a custom session header and renamed handshake members all pass
// from Config into the engine, and a client with the matching profile completes a 426
// renegotiation and a round trip to the upstream.
func TestProxyCustomHandshakeProfile(t *testing.T) {
	up := newUpstream(t)
	srv, _ := start(t, map[string]string{
		"VEILGATE_UPSTREAM":       up.URL,
		"VEILGATE_OPEN_PATH":      "/start",
		"VEILGATE_CALL_PATH":      "/go",
		"VEILGATE_SESSION_HEADER": "X-Tunnel-Id",
		"VEILGATE_FIELD_V":        "ver",
		"VEILGATE_FIELD_SUITES":   "offer",
		"VEILGATE_FIELD_SUITE":    "chosen",
		"VEILGATE_FIELD_PK":       "key",
		"VEILGATE_FIELD_SID":      "session",
		"VEILGATE_FIELD_CT":       "cipher",
		"VEILGATE_MIN_LEVEL":      "5",
	})
	fields := veilgate.Fields{V: "ver", Suites: "offer", Suite: "chosen", Pk: "key", Sid: "session", Ct: "cipher"}
	profile := func(suites ...string) *testclient.Client {
		return &testclient.Client{
			BaseURL: srv.URL, Token: token, Suites: suites,
			OpenPath: "/start", CallPath: "/go", SessionHeader: "X-Tunnel-Id", Fields: fields,
		}
	}
	res, err := profile(veilgate.SuiteHybrid768).Hello()
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != http.StatusUpgradeRequired || res.JSON["chosen"] != veilgate.SuiteHybrid1024 {
		t.Fatalf("426 with custom names: %d %s", res.Status, res.Body)
	}
	c := profile(veilgate.SuiteHybrid1024, veilgate.SuiteHybrid768)
	if r, err := c.Hello(); err != nil || r.Status != http.StatusOK {
		t.Fatalf("hello: %v %+v", err, r)
	}
	in, err := c.Call(testclient.Message{M: "GET", P: "/json"})
	if err != nil {
		t.Fatal(err)
	}
	if in.Status != http.StatusCreated {
		t.Fatalf("inner status %d: %s", in.Status, in.Body)
	}
	if got := up.take(); got == nil || got.URI != "/json" {
		t.Fatalf("upstream did not see the restored request: %+v", got)
	}
}

type forwardedFor string

func (f forwardedFor) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", string(f))
	return http.DefaultTransport.RoundTrip(r)
}

func TestClientIP(t *testing.T) {
	p := &Proxy{cfg: load(t, map[string]string{
		"VEILGATE_ENABLED": "false", "VEILGATE_TRUSTED_PROXIES": "127.0.0.1, 10.0.0.0/8, ::1",
	})}
	req := func(remote string, xff ...string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/pq/call", nil)
		r.RemoteAddr = remote
		for _, v := range xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		return r
	}
	cases := []struct {
		name, remote string
		xff          []string
		want         string
	}{
		{"no header", "127.0.0.1:5000", nil, "127.0.0.1"},
		{"single hop", "127.0.0.1:5000", []string{"203.0.113.9"}, "203.0.113.9"},
		{"client-supplied prefix is ignored", "127.0.0.1:5000", []string{"6.6.6.6, 203.0.113.9"}, "203.0.113.9"},
		{"chain of trusted proxies", "127.0.0.1:5000", []string{"203.0.113.9, 10.1.2.3"}, "203.0.113.9"},
		{"several header lines", "10.0.0.1:5000", []string{"6.6.6.6", "203.0.113.9", "10.9.9.9"}, "203.0.113.9"},
		{"all trusted: leftmost", "127.0.0.1:5000", []string{"10.0.0.5, 10.0.0.6"}, "10.0.0.5"},
		{"untrusted peer: header ignored", "198.51.100.1:5000", []string{"203.0.113.9"}, "198.51.100.1"},
		{"garbage nearest hop: peer", "127.0.0.1:5000", []string{"203.0.113.9, nonsense"}, "127.0.0.1"},
		{"ipv6 peer and client", "[::1]:5000", []string{"2001:db8::1"}, "2001:db8::1"},
		{"address with port", "127.0.0.1:5000", []string{"203.0.113.9:4711"}, "203.0.113.9"},
		{"v4-mapped peer", "[::ffff:127.0.0.1]:5000", []string{"203.0.113.9"}, "203.0.113.9"},
	}
	for _, c := range cases {
		if got := p.ClientIP(req(c.remote, c.xff...)); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}

	single := &Proxy{cfg: load(t, map[string]string{"VEILGATE_ENABLED": "false", "VEILGATE_CLIENT_IP_HEADER": "X-Real-IP"})}
	r := req("127.0.0.1:1", "6.6.6.6")
	r.Header.Set("X-Real-IP", "203.0.113.9")
	if got := single.ClientIP(r); got != "203.0.113.9" {
		t.Errorf("X-Real-IP: got %s", got)
	}
}

func TestLoadConfig(t *testing.T) {
	files := map[string]string{"/run/secrets/token": "file-token-0123456789\n", "/run/secrets/internal": " s3cret \n"}
	readFile := func(name string) ([]byte, error) {
		if v, ok := files[name]; ok {
			return []byte(v), nil
		}
		return nil, errors.New("no such file")
	}
	env := map[string]string{
		"VEILGATE_TOKEN_FILE": "/run/secrets/token", "VEILGATE_UPSTREAM": "http://127.0.0.1:8080",
		"VEILGATE_MIN_LEVEL": "5", "VEILGATE_ALLOWED_ORIGINS": "https://a.example, https://b.example",
		"VEILGATE_MAX_BODY_SIZE": "2048", "VEILGATE_INTERNAL_HEADER": "X-Tunnel", "VEILGATE_INTERNAL_SECRET_FILE": "/run/secrets/internal",
		"VEILGATE_LISTEN": "0.0.0.0:9000",
	}
	getenv := func(k string) string { return env[k] }
	cfg, err := Load([]string{"-listen", "127.0.0.1:9999", "-base-path", "/tunnel"}, getenv, readFile, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Token != "file-token-0123456789" || cfg.InternalSecret != "s3cret" || cfg.InternalHeader != "X-Tunnel" {
		t.Errorf("secrets: %+v", cfg)
	}
	if cfg.Listen != "127.0.0.1:9999" || cfg.BasePath != "/tunnel" { // flags win over the environment
		t.Errorf("flags: %s %s", cfg.Listen, cfg.BasePath)
	}
	if cfg.MinLevel != 5 || cfg.MaxBodySize != 2048 || len(cfg.AllowedOrigins) != 2 || !cfg.Enabled || !cfg.PreserveHost {
		t.Errorf("values: %+v", cfg)
	}
	if cfg.Upstream.Host != "127.0.0.1:8080" || len(cfg.TrustedProxies) != 2 {
		t.Errorf("upstream/trusted: %+v", cfg)
	}

	defaults := load(t, map[string]string{"VEILGATE_TOKEN": "t", "VEILGATE_UPSTREAM": "http://app:8080"})
	if defaults.Listen != "127.0.0.1:8787" || defaults.BasePath != "/pq" || defaults.MinLevel != 3 || defaults.MaxBodySize != 1<<20 {
		t.Errorf("defaults: %+v", defaults)
	}

	bad := []map[string]string{
		{"VEILGATE_UPSTREAM": "http://app:8080"},                                                       // no token
		{"VEILGATE_TOKEN": "t"},                                                                        // no upstream
		{"VEILGATE_TOKEN": "t", "VEILGATE_UPSTREAM": "app:8080"},                                       // no scheme
		{"VEILGATE_TOKEN": "t", "VEILGATE_UPSTREAM": "http://user:pw@app:8080"},                        // credentials in the URL
		{"VEILGATE_TOKEN": "t", "VEILGATE_UPSTREAM": "http://app:8080", "VEILGATE_MIN_LEVEL": "4"},     // no such level
		{"VEILGATE_TOKEN": "t", "VEILGATE_UPSTREAM": "http://app:8080", "VEILGATE_ENABLED": "maybe"},   // not a boolean
		{"VEILGATE_TOKEN": "t", "VEILGATE_UPSTREAM": "http://app:8080", "VEILGATE_MAX_BODY_SIZE": "x"}, // not a number
		{"VEILGATE_TOKEN": "t", "VEILGATE_UPSTREAM": "http://app:8080", "VEILGATE_TRUSTED_PROXIES": "proxy.local"},
		{"VEILGATE_TOKEN_FILE": "/missing", "VEILGATE_UPSTREAM": "http://app:8080"},
	}
	for i, env := range bad {
		_, err := Load(nil, func(k string) string { return env[k] }, readFile, io.Discard)
		if err == nil {
			t.Errorf("case %d: accepted %v", i, env)
		} else if strings.Contains(err.Error(), "pw") && i == 3 {
			t.Errorf("case %d: the error repeats the credentials: %v", i, err)
		}
	}
	if _, err := Load([]string{"extra"}, func(string) string { return "" }, readFile, io.Discard); err == nil {
		t.Error("stray argument accepted")
	}
}
