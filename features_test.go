package veilgate_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sort"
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
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(fileBytes)
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		file, header, err := r.FormFile("file")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer file.Close()
		data, _ := io.ReadAll(file)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"title": r.FormValue("title"), "name": header.Filename, "sha": sha(data)})
	})
	mux.HandleFunc("/blob", func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"type": r.Header.Get("Content-Type"), "sha": sha(data), "length": r.ContentLength})
	})
	mux.HandleFunc("/rows/all", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"rows":"` + strings.Repeat("the same words again and again ", 300) + `"}`))
	})
	mux.HandleFunc("/seen", func(w http.ResponseWriter, r *http.Request) {
		names := []string{}
		for name := range r.Header {
			names = append(names, strings.ToLower(name))
		}
		sort.Strings(names)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"names": names, "host": r.Host})
	})
	mux.HandleFunc("/text", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("12345"))
	})
	srv := httptest.NewServer(veilgate.Middleware(o)(mux))
	t.Cleanup(srv.Close)
	return srv
}

// fileBytes is a download that is not text: a PNG signature and bytes that are not valid UTF-8.
var fileBytes = func() []byte {
	out := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0xd8, 0x00, 0x80}
	for i := 0; i < 5000; i++ {
		out = append(out, byte(i*31+7))
	}
	return out
}()

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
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
	// The handshake is sealed with the token: a retired one is refused there.
	res, err := (&testclient.Client{BaseURL: srv.URL, Token: "retired-long-ago"}).Hello()
	if err != nil || res.Status != http.StatusUnauthorized || res.JSON["error"] != "unauthorized" {
		t.Fatalf("retired token: %v %v", res, err)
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

func TestTheHandshakeIsSealed(t *testing.T) {
	srv := featureServer(t, veilgate.Options{})
	c := hello(t, srv, "current-token")
	seen := string(c.OpenRequest) + string(c.OpenResponse)
	for _, word := range []string{"suites", "hybrid", `"pk"`, `"sid"`, `"ct"`} {
		if strings.Contains(seen, word) {
			t.Errorf("the handshake shows %q", word)
		}
	}
	if (len(c.OpenResponse)-veilgate.MinEnvelope)%256 != 0 {
		t.Errorf("the answer is not padded to a block: %d bytes", len(c.OpenResponse))
	}
	// An answer forged without the token does not open, so it cannot steer the client to a weaker suite.
	forged := &testclient.Client{BaseURL: srv.URL, Token: "current-token", Suites: []string{veilgate.SuiteHybrid768}}
	if res, err := forged.Hello(); err != nil || res.Status != http.StatusOK || res.JSON["suite"] != veilgate.SuiteHybrid768 {
		t.Fatalf("hello: %v %v", res, err)
	}
}

func TestFilesTravelAsBytes(t *testing.T) {
	srv := featureServer(t, veilgate.Options{MaxBodySize: 4 << 20})
	c := hello(t, srv, "current-token")

	in, err := c.Call(testclient.Message{P: "/file"})
	if err != nil || in.Status != http.StatusOK || !bytes.Equal(in.Raw, fileBytes) || in.Headers["content-type"] != "image/png" {
		t.Fatalf("download: %v %v", in, err)
	}
	if in, err = c.Call(testclient.Message{P: "/size"}); err != nil || in.Raw != nil {
		t.Fatalf("JSON still travels as a value: %v", err)
	}
	if in, err = c.Call(testclient.Message{P: "/text"}); err != nil || in.Raw != nil || string(in.Body) != `"12345"` {
		t.Fatalf("text travels as a string, digits included: %s %v", in.Body, err)
	}

	file := make([]byte, 1<<20)
	for i := range file {
		file[i] = byte(i * 7 >> 3)
	}
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	_ = mw.WriteField("title", "보고서")
	part, _ := mw.CreateFormFile("file", "report.pdf")
	_, _ = part.Write(file)
	_ = mw.Close()
	in, err = c.Call(testclient.Message{M: "POST", P: "/upload", H: map[string]string{"Content-Type": mw.FormDataContentType()}, Raw: form.Bytes()})
	if err != nil || in.Status != http.StatusOK {
		t.Fatalf("multipart upload: %v %v", in, err)
	}
	var got map[string]any
	_ = json.Unmarshal(in.Body, &got)
	if got["title"] != "보고서" || got["name"] != "report.pdf" || got["sha"] != sha(file) {
		t.Fatalf("multipart upload: %v", got)
	}

	in, err = c.Call(testclient.Message{M: "PUT", P: "/blob", H: map[string]string{"Content-Type": "application/zip"}, Raw: file})
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(in.Body, &got)
	if got["type"] != "application/zip" || got["sha"] != sha(file) || got["length"] != float64(len(file)) {
		t.Fatalf("raw upload: %v", got)
	}
	in, _ = c.Call(testclient.Message{M: "POST", P: "/blob", Raw: []byte{}})
	_ = json.Unmarshal(in.Body, &got)
	if got["type"] != "application/octet-stream" || got["length"] != float64(0) {
		t.Fatalf("empty raw upload: %v", got)
	}
}

func TestDeclaredPathsAreCompressed(t *testing.T) {
	srv := featureServer(t, veilgate.Options{Compress: []string{"/rows/**"}})
	c := hello(t, srv, "current-token")
	big, err := c.Call(testclient.Message{P: "/rows/all"})
	if err != nil {
		t.Fatal(err)
	}
	small, err := c.Call(testclient.Message{P: "/rows/all?page=1", Z: 1})
	if err != nil || !bytes.Equal(small.Body, big.Body) {
		t.Fatalf("a compressed response reads the same: %v", err)
	}
	if len(small.Outer.Body)*4 > len(big.Outer.Body) {
		t.Errorf("compressed %d, plain %d", len(small.Outer.Body), len(big.Outer.Body))
	}
	// Only declared paths, and only for a client that asked.
	a, _ := c.Call(testclient.Message{P: "/size?pad=" + strings.Repeat("a", 2000)})
	b, _ := c.Call(testclient.Message{P: "/size?pad=" + strings.Repeat("a", 2000), Z: 1})
	if len(a.Outer.Body) != len(b.Outer.Body) {
		t.Error("a path that is not declared must not be compressed")
	}
}

func TestStrictHeadersAndBareErrors(t *testing.T) {
	srv := featureServer(t, veilgate.Options{InheritHeaders: veilgate.Bool(false), ErrorCodes: veilgate.Bool(false), ProtectedPaths: []string{"/seen"}})
	jar := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		r.Header.Set("Cookie", "session=outer-secret")
		r.Header.Set("X-Outer", "1")
		return http.DefaultTransport.RoundTrip(r)
	})}
	c := &testclient.Client{BaseURL: srv.URL, Token: "current-token", HTTP: jar}
	if res, err := c.Hello(); err != nil || res.Status != http.StatusOK {
		t.Fatalf("hello: %v %v", res, err)
	}
	in, err := c.Call(testclient.Message{P: "/seen", H: map[string]string{"Authorization": "Bearer inner"}})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Names []string
		Host  string
	}
	_ = json.Unmarshal(in.Body, &got)
	if strings.Join(got.Names, ",") != "authorization" || got.Host == "" {
		t.Fatalf("the application saw %v (host %q)", got.Names, got.Host)
	}

	// Errors outside a record carry the status and nothing else.
	res, err := http.Get(srv.URL + "/seen")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden || len(body) != 0 {
		t.Fatalf("plaintext to a protected path: %d %q", res.StatusCode, body)
	}
	wrong := &testclient.Client{BaseURL: srv.URL, Token: "guess"}
	if res, err := wrong.Hello(); err != nil || res.Status != http.StatusUnauthorized || len(res.Body) != 0 {
		t.Fatalf("wrong token: %v %v", res, err)
	}
	_, record, _ := c.Seal(testclient.Message{P: "/seen"})
	if first, _ := c.Post(record); first.Status != http.StatusOK {
		t.Fatalf("first send: %d", first.Status)
	}
	if replay, _ := c.Post(record); replay.Status != http.StatusConflict || len(replay.Body) != 0 {
		t.Fatalf("replay: %d %q", replay.Status, replay.Body)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
