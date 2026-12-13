package veilgate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
)

type tunnelKey struct{}

// Tunnelled reports whether the request arrived through the tunnel and was restored by the
// middleware. Handlers can use it to refuse plaintext access.
func Tunnelled(r *http.Request) bool {
	v, _ := r.Context().Value(tunnelKey{}).(bool)
	return v
}

// Middleware returns net/http middleware built from the options. It panics when the options
// are invalid (no token, impossible MinLevel, bad pattern): use New and Engine.Middleware to
// handle that as an error.
//
//	mux := http.NewServeMux()
//	http.ListenAndServe(":8080", veilgate.Middleware(veilgate.Options{Token: token})(mux))
func Middleware(o Options) func(http.Handler) http.Handler {
	e, err := New(o)
	if err != nil {
		panic(err)
	}
	return e.Middleware
}

// Middleware wraps next. A tunnelled call is restored in place: method, URL, headers and body
// become those of the inner request and next runs, so routes and handlers see an ordinary
// request. Whatever they write is buffered and sent back as one sealed record. Requests to
// protected paths that do not come through the tunnel are refused with 403.
func (e *Engine) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !e.enabled {
			next.ServeHTTP(w, r)
			return
		}
		isOpen := r.URL.Path == e.openPath
		if !isOpen && r.URL.Path != e.callPath {
			// Sensitive endpoints may be declared tunnel-only: refuse them in plaintext.
			if e.protectedRequest(r) {
				writeJSON(w, http.StatusForbidden, nil, nil) // no body: nothing says why
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		cors := e.CORSHeaders(r.Header.Get("Origin"))
		if r.Method == http.MethodOptions {
			setHeaders(w, cors)
			setHeaders(w, e.preflightHeaders())
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, e.errorReply(0, "method_not_allowed").JSON, cors)
			return
		}
		client := e.clientOf(r)
		fail := func() { writeJSON(w, http.StatusInternalServerError, e.errorReply(0, "veilgate_error").JSON, cors) }
		tooBig := func() { writeJSON(w, http.StatusRequestEntityTooLarge, e.errorReply(0, "too_large").JSON, cors) }

		if isOpen {
			body, tooLarge, err := readLimited(w, r, MaxHelloBytes)
			if tooLarge {
				tooBig()
				return
			} else if err != nil {
				return // the client went away mid-body
			}
			reply, err := e.Hello(r.Context(), body, client)
			if err != nil {
				fail()
				return
			}
			if reply.Bytes != nil {
				setHeaders(w, cors)
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Length", strconv.Itoa(len(reply.Bytes)))
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(reply.Status)
				_, _ = w.Write(reply.Bytes)
				return
			}
			writeJSON(w, reply.Status, reply.JSON, cors)
			return
		}

		record, tooLarge, err := readLimited(w, r, e.maxBodySize+MinRecord+SIDBytes)
		if tooLarge {
			tooBig()
			return
		} else if err != nil {
			return
		}
		call, reply, err := e.Open(r.Context(), r.Header.Get(e.sessionHdr), record, client)
		if err != nil {
			fail()
			return
		}
		if reply != nil {
			writeJSON(w, reply.Status, reply.JSON, cors)
			return
		}
		sendSealed := func(status int, body []byte, appHeaders http.Header) {
			// The application's headers travel inside the record; only the outer ones stay visible.
			inner, outer := e.SplitHeaders(appHeaders)
			sealed, err := e.SealWithHeaders(r.Context(), call.Ctx, status, body, inner)
			if errors.Is(err, ErrSessionGone) {
				// The session vanished while the application was working: make the client handshake again.
				writeJSON(w, http.StatusUnauthorized, e.errorReply(0, "pq_session").JSON, cors)
				return
			} else if err != nil {
				fail()
				return
			}
			h := w.Header()
			for k, v := range outer {
				h[k] = v
			}
			setHeaders(w, cors)
			h.Set("Content-Type", "application/octet-stream")
			h.Set("Content-Length", strconv.Itoa(len(sealed)))
			h.Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(sealed)
		}
		badRequest := []byte(`{"error":"bad_request"}`)
		if call.Invalid {
			sendSealed(http.StatusBadRequest, badRequest, nil)
			return
		}
		inner, err := e.restoreRequest(r, call)
		if err != nil {
			sendSealed(http.StatusBadRequest, badRequest, nil)
			return
		}
		capture := &captureWriter{header: http.Header{}}
		next.ServeHTTP(capture, inner)
		sendSealed(capture.statusCode(), capture.body.Bytes(), capture.header)
	})
}

// protectedRequest checks the path as sent, as decoded and as cleaned, so that an encoded or
// dot-segmented spelling of a protected path is refused too.
func (e *Engine) protectedRequest(r *http.Request) bool {
	if len(e.protected.compiled) == 0 {
		return false
	}
	decoded := r.URL.Path
	return e.protected.Match(r.URL.EscapedPath()) || e.protected.Match(decoded) || e.protected.Match(path.Clean("/"+decoded))
}

func (e *Engine) clientOf(r *http.Request) string {
	if e.clientKey != nil {
		if k := e.clientKey(r); k != "" {
			return k
		}
	}
	return RemoteIP(r)
}

// RemoteIP returns the IP address of the TCP peer of the request.
func RemoteIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "unknown"
}

func setHeaders(w http.ResponseWriter, h map[string]string) {
	for k, v := range h {
		w.Header().Set(k, v)
	}
}

func writeJSON(w http.ResponseWriter, status int, v map[string]any, headers map[string]string) {
	if v == nil {
		// The bare status: error codes are switched off, or there is nothing to say.
		setHeaders(w, headers)
		w.Header().Set("Content-Length", "0")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		return
	}
	b, _ := json.Marshal(v)
	setHeaders(w, headers)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// readLimited reads at most limit bytes of the body; tooLarge is true when there is more.
func readLimited(w http.ResponseWriter, r *http.Request, limit int) (body []byte, tooLarge bool, err error) {
	if r.ContentLength > int64(limit) {
		return nil, true, nil
	}
	body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limit)))
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return nil, true, nil
	}
	return body, false, err
}

// restoreRequest builds the request the application sees: the inner method, URL, headers and
// body on top of the outer request's connection details.
func (e *Engine) restoreRequest(r *http.Request, call *Call) (*http.Request, error) {
	u, err := url.ParseRequestURI(call.Path)
	if err != nil || u.Host != "" || u.Scheme != "" {
		return nil, errors.New("veilgate: bad inner path")
	}
	inner := r.Clone(context.WithValue(r.Context(), tunnelKey{}, true))
	if !e.inherit {
		// Strict mode: nothing of the outer request reaches the application; Host is in r.Host.
		inner.Header = http.Header{}
	}
	for _, h := range []string{e.sessionHdr, "Content-Length", "Content-Type", "Transfer-Encoding", "Accept-Encoding"} {
		if h != "" {
			inner.Header.Del(h)
		}
	}
	for name, value := range call.Headers {
		if validHeaderName(name) && validHeaderValue(value) {
			inner.Header.Set(name, value)
		}
	}
	// A raw body (a file, a multipart form) is handed on byte for byte; a JSON value as its text.
	body := []byte(call.Body)
	fallbackType := "application/json"
	if call.Raw != nil {
		body, fallbackType = call.Raw, "application/octet-stream"
	}
	if body != nil {
		if inner.Header.Get("Content-Type") == "" {
			inner.Header.Set("Content-Type", fallbackType)
		}
		inner.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
	inner.Method = call.Method
	inner.URL = u
	inner.RequestURI = call.Path
	inner.ContentLength = int64(len(body))
	inner.TransferEncoding = nil
	inner.Trailer = nil
	inner.Form, inner.PostForm, inner.MultipartForm = nil, nil, nil
	if body == nil {
		inner.Body = http.NoBody
		inner.GetBody = func() (io.ReadCloser, error) { return http.NoBody, nil }
	} else {
		inner.Body = io.NopCloser(bytes.NewReader(body))
		inner.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	return inner, nil
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}

func validHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < 0x20 && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}

// captureWriter buffers everything the application writes.
type captureWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (c *captureWriter) Header() http.Header { return c.header }

func (c *captureWriter) WriteHeader(status int) {
	if c.status == 0 && status >= 200 { // 1xx informational responses are not the final status
		c.status = status
	}
}

func (c *captureWriter) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.body.Write(p)
}

func (c *captureWriter) WriteString(s string) (int, error) { return c.Write([]byte(s)) }

// Flush is a no-op: the response leaves as one record when the handler returns.
func (c *captureWriter) Flush() {}

func (c *captureWriter) statusCode() int {
	if c.status == 0 {
		return http.StatusOK
	}
	return c.status
}
