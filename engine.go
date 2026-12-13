// Package veilgate is the server half of the Veilgate protocol v1: a post-quantum encrypted
// application-layer tunnel (hybrid ML-KEM key exchange, AES-256-GCM records) carried inside
// ordinary HTTPS between the browser and your server.
//
// Engine implements the protocol independent of any HTTP framework. Middleware plugs it into
// net/http so a Go application sees tunnelled calls as ordinary requests. The veilgate-proxy
// command (cmd/veilgate-proxy) does the same for any backend behind nginx, Apache, Caddy or
// HAProxy.
package veilgate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Limits and names fixed by the protocol.
const (
	MaxHelloBytes = 16 * 1024
	SessionHeader = "X-PQ-Session"
)

var methods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}

// Headers a tunnelled request may not set: they describe the outer hop, not the inner request.
var hopHeaders = map[string]bool{
	"host": true, "content-length": true, "transfer-encoding": true, "connection": true,
	"accept-encoding": true, "x-pq-session": true,
}

// Lockout limits failed records per client before the endpoints answer 429.
type Lockout struct {
	MaxFailures int           // default 10; negative disables the lockout
	Duration    time.Duration // default 15 minutes
}

// CORS configures cross-origin access to the tunnel endpoints.
type CORS struct {
	AllowedOrigins   []string // exact origins, or "*"
	AllowCredentials bool
}

// Options configures an Engine. The zero value of every field selects the default.
type Options struct {
	// Enabled switches Veilgate off when it points to false: no endpoints, no protected paths,
	// requests pass straight through. nil means enabled. See Bool.
	Enabled *bool
	// Token is the shared access token. It is never sent: it salts the key schedule, so a client
	// with another token cannot produce a record that opens.
	Token string
	// TokenFunc supplies the token instead of Token, for example from a secret manager.
	TokenFunc func(ctx context.Context) (string, error)
	// BasePath is where /hello and /call live. Default "/pq".
	BasePath string
	// MinLevel is the minimum NIST level a client must negotiate: 3 (default) or 5.
	MinLevel int
	// ProtectedPaths are patterns reachable only through the tunnel, e.g. "/auth/**".
	ProtectedPaths []string
	// Store holds the sessions. Default: a new MemoryStore.
	Store SessionStore
	// SessionTTL is the idle lifetime of an authenticated session. Default 24 h.
	SessionTTL time.Duration
	// PendingTTL is the lifetime of a session that has not opened a record yet. Default 60 s.
	PendingTTL time.Duration
	// SeenMax is the replay window: counters remembered per session. Default 1024.
	SeenMax int
	// MaxBodySize is the largest tunnelled request, in bytes. Default 1 MiB.
	MaxBodySize int
	// Lockout configures the failed-record lockout.
	Lockout Lockout
	// CORS configures cross-origin access to the tunnel endpoints.
	CORS CORS
	// ClientKey identifies a client for the lockout. Default: the IP of the TCP peer. Behind a
	// reverse proxy set it to read the address the proxy reports.
	ClientKey func(r *http.Request) string
}

// Bool returns a pointer to b, for Options.Enabled.
func Bool(b bool) *bool { return &b }

// Engine is the protocol state machine: Hello answers the handshake, Open turns a request
// record back into a request, Seal turns the response into a record.
type Engine struct {
	enabled     bool
	tokenFunc   func(ctx context.Context) (string, error)
	helloPath   string
	callPath    string
	allowed     []string
	protected   *PathMatcher
	store       SessionStore
	sessionTTL  time.Duration
	pendingTTL  time.Duration
	seenMax     int
	maxBodySize int
	maxFailures int
	lockFor     time.Duration
	cors        CORS
	clientKey   func(r *http.Request) string
}

// New validates the options and builds an Engine.
func New(o Options) (*Engine, error) {
	e := &Engine{enabled: o.Enabled == nil || *o.Enabled}
	switch {
	case o.TokenFunc != nil:
		e.tokenFunc = o.TokenFunc
	case o.Token != "":
		token := o.Token
		e.tokenFunc = func(context.Context) (string, error) { return token, nil }
	case e.enabled:
		return nil, errors.New("veilgate: set Token or TokenFunc (or disable with Enabled: veilgate.Bool(false))")
	}
	base := o.BasePath
	if base == "" {
		base = "/pq"
	}
	base = strings.TrimRight(base, "/")
	e.helloPath, e.callPath = base+"/hello", base+"/call"

	minLevel := o.MinLevel
	if minLevel == 0 {
		minLevel = 3
	}
	for _, s := range SuitesByLevel(minLevel) {
		e.allowed = append(e.allowed, s.ID)
	}
	if len(e.allowed) == 0 {
		return nil, fmt.Errorf("veilgate: MinLevel %d excludes every suite (use 3 or 5)", minLevel)
	}
	var err error
	if e.protected, err = NewPathMatcher(o.ProtectedPaths); err != nil {
		return nil, fmt.Errorf("veilgate: ProtectedPaths: %w", err)
	}
	if e.store = o.Store; e.store == nil {
		e.store = NewMemoryStore()
	}
	e.sessionTTL = orDuration(o.SessionTTL, 24*time.Hour)
	e.pendingTTL = orDuration(o.PendingTTL, time.Minute)
	e.seenMax = orInt(o.SeenMax, 1024)
	e.maxBodySize = orInt(o.MaxBodySize, 1<<20)
	e.maxFailures = orInt(o.Lockout.MaxFailures, 10)
	e.lockFor = orDuration(o.Lockout.Duration, 15*time.Minute)
	e.cors = CORS{AllowedOrigins: append([]string(nil), o.CORS.AllowedOrigins...), AllowCredentials: o.CORS.AllowCredentials}
	e.clientKey = o.ClientKey
	return e, nil
}

func orDuration(v, def time.Duration) time.Duration {
	if v == 0 {
		return def
	}
	return v
}

func orInt(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

// Enabled reports whether the engine does anything at all.
func (e *Engine) Enabled() bool { return e.enabled }

// HelloPath is the handshake endpoint, e.g. "/pq/hello".
func (e *Engine) HelloPath() string { return e.helloPath }

// CallPath is the record endpoint, e.g. "/pq/call".
func (e *Engine) CallPath() string { return e.callPath }

// MaxBodySize is the largest accepted tunnelled request, in bytes.
func (e *Engine) MaxBodySize() int { return e.maxBodySize }

// IsProtected reports whether the path may only be reached through the tunnel.
func (e *Engine) IsProtected(path string) bool { return e.protected.Match(path) }

// Store returns the session store in use.
func (e *Engine) Store() SessionStore { return e.store }

func (e *Engine) locked(ctx context.Context, client string) (bool, error) {
	if e.maxFailures <= 0 {
		return false, nil
	}
	n, err := e.store.Failures(ctx, client)
	return n >= e.maxFailures, err
}

// Reply is a plaintext JSON answer of the tunnel endpoints: a handshake result or an error.
type Reply struct {
	Status int
	JSON   map[string]any
}

func errorReply(status int, code string) *Reply {
	return &Reply{Status: status, JSON: map[string]any{"error": code}}
}

// Hello answers POST {base}/hello. body is the raw JSON request; client identifies the caller
// for the lockout. A non-nil error means the store or the token source failed.
func (e *Engine) Hello(ctx context.Context, body []byte, client string) (*Reply, error) {
	if locked, err := e.locked(ctx, client); err != nil {
		return nil, err
	} else if locked {
		return errorReply(http.StatusTooManyRequests, "locked"), nil
	}
	bad := errorReply(http.StatusBadRequest, "bad_request")

	var parsed any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		return bad, nil
	}
	req, ok := parsed.(map[string]any)
	if !ok {
		return bad, nil
	}
	v, ok := req["v"].(json.Number)
	if !ok {
		return bad, nil
	}
	if f, err := v.Float64(); err != nil || f != Version {
		return bad, nil
	}
	list, ok := req["suites"].([]any)
	if !ok {
		return bad, nil
	}
	offered := make([]string, len(list))
	for i, x := range list {
		if s, ok := x.(string); ok {
			offered[i] = s
		} else {
			offered[i] = fmt.Sprint(x)
		}
	}
	// The client's most-preferred suite that meets our minimum level.
	pick := ""
	for _, id := range offered {
		if contains(e.allowed, id) {
			pick = id
			break
		}
	}
	if pick == "" {
		return &Reply{Status: http.StatusUpgradeRequired, JSON: map[string]any{"error": "suite_required", "suite": e.allowed[0]}}, nil
	}
	// The client sent the public key of its FIRST preference; if we chose another suite it must resend.
	if pick != offered[0] {
		return &Reply{Status: http.StatusUpgradeRequired, JSON: map[string]any{"error": "suite_required", "suite": pick}}, nil
	}
	suite := SuiteByID(pick)
	pkText, _ := req["pk"].(string)
	pk, ok := decodeBase64(pkText)
	if !ok || len(pk) != suite.PublicKeySize {
		return bad, nil
	}
	ct, shared, err := suite.Encapsulate(pk)
	if errors.Is(err, ErrBadKey) {
		return bad, nil
	} else if err != nil {
		return nil, err
	}
	token, err := e.tokenFunc(ctx)
	if err != nil {
		return nil, fmt.Errorf("veilgate: token: %w", err)
	}
	keys, err := DeriveKeys(suite, shared, token, pk, ct)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	sid := base64.RawURLEncoding.EncodeToString(raw)
	if err := e.store.Create(ctx, sid, Session{Suite: suite.ID, C2S: keys.C2S, S2C: keys.S2C, Chan: keys.Chan}, e.pendingTTL); err != nil {
		return nil, err
	}
	return &Reply{Status: http.StatusOK, JSON: map[string]any{
		"v": Version, "suite": suite.ID, "sid": sid, "ct": base64.StdEncoding.EncodeToString(ct),
	}}, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// decodeBase64 accepts standard and URL-safe alphabets, with or without padding.
func decodeBase64(s string) ([]byte, bool) {
	s = strings.TrimRight(s, "=")
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, true
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, true
	}
	return nil, false
}

// CallContext links an opened request to the response that answers it.
type CallContext struct {
	SID     string
	Counter uint64 // counter of the request record
	s2c     []byte
}

// Call is a request recovered from a record.
type Call struct {
	Ctx *CallContext
	// Invalid is true when the record opened but its content is not a usable request. Answer
	// it inside the tunnel with status 400 and {"error":"bad_request"}.
	Invalid bool
	Method  string
	Path    string            // path and query string, starts with a single "/"
	Headers map[string]string // lower-case names; outer-hop headers already removed
	Body    json.RawMessage   // compact JSON value, nil when the request has no body
}

type innerMessage struct {
	M json.RawMessage `json:"m"`
	P json.RawMessage `json:"p"`
	B json.RawMessage `json:"b"`
	H json.RawMessage `json:"h"`
}

// Open handles the record of POST {base}/call. It returns either a Call, or a Reply to send in
// plaintext (401 pq_session, 401 unauthorized, 409 pq_replay, 413 too_large, 429 locked,
// 400 bad_request). A non-nil error means the store failed.
func (e *Engine) Open(ctx context.Context, sid string, record []byte, client string) (*Call, *Reply, error) {
	if sid == "" || len(sid) > 64 {
		return nil, errorReply(http.StatusUnauthorized, "pq_session"), nil
	}
	if locked, err := e.locked(ctx, client); err != nil {
		return nil, nil, err
	} else if locked {
		return nil, errorReply(http.StatusTooManyRequests, "locked"), nil
	}
	if len(record) > e.maxBodySize+MinRecord {
		return nil, errorReply(http.StatusRequestEntityTooLarge, "too_large"), nil
	}
	session, err := e.store.Find(ctx, sid)
	if err != nil {
		return nil, nil, err
	}
	if session == nil {
		return nil, errorReply(http.StatusUnauthorized, "pq_session"), nil
	}
	if len(record) < MinRecord {
		return nil, errorReply(http.StatusBadRequest, "bad_request"), nil
	}
	counter, plain, err := OpenRecord(session.C2S, RequestAAD(), record)
	if err != nil {
		// Wrong token or tampering. A never-authenticated session is burned; count the failure.
		if !session.Authenticated {
			if err := e.store.Delete(ctx, sid); err != nil {
				return nil, nil, err
			}
		}
		if _, err := e.store.RecordFailure(ctx, client, e.lockFor); err != nil {
			return nil, nil, err
		}
		return nil, errorReply(http.StatusUnauthorized, "unauthorized"), nil
	}
	fresh, err := e.store.AcceptCounter(ctx, sid, counter, e.seenMax, e.sessionTTL)
	if err != nil {
		return nil, nil, err
	}
	if !fresh {
		return nil, errorReply(http.StatusConflict, "pq_replay"), nil
	}
	call := &Call{Ctx: &CallContext{SID: sid, Counter: counter, s2c: session.S2C}}

	var msg innerMessage
	if json.Unmarshal(plain, &msg) != nil {
		call.Invalid = true
		return call, nil, nil
	}
	method := "GET"
	if !isNull(msg.M) {
		if json.Unmarshal(msg.M, &method) != nil {
			call.Invalid = true
			return call, nil, nil
		}
		method = strings.ToUpper(method)
	}
	var path string
	if isNull(msg.P) || json.Unmarshal(msg.P, &path) != nil || !methods[method] ||
		!strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		call.Invalid = true
		return call, nil, nil
	}
	call.Method, call.Path, call.Headers = method, path, map[string]string{}
	if !isNull(msg.H) {
		var h map[string]any
		dec := json.NewDecoder(bytes.NewReader(msg.H))
		dec.UseNumber()
		if dec.Decode(&h) == nil {
			for k, v := range h {
				name := strings.ToLower(k)
				if hopHeaders[name] {
					continue
				}
				switch x := v.(type) {
				case string:
					call.Headers[name] = x
				case json.Number:
					call.Headers[name] = x.String()
				case bool:
					call.Headers[name] = strconv.FormatBool(x)
				}
			}
		}
	}
	if !isNull(msg.B) {
		var compact bytes.Buffer
		if json.Compact(&compact, msg.B) == nil {
			call.Body = compact.Bytes()
		}
	}
	return call, nil, nil
}

func isNull(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}

// ErrSessionGone is returned by Seal when the session expired or was deleted mid-call.
var ErrSessionGone = errors.New("veilgate: session vanished while sealing")

// Seal turns the inner response into one record bound to the request counter. body is the raw
// response body: JSON travels as a JSON value, anything else as a string, nothing is omitted.
func (e *Engine) Seal(ctx context.Context, cc *CallContext, status int, body []byte) ([]byte, error) {
	var plain bytes.Buffer
	plain.WriteString(`{"s":`)
	plain.WriteString(strconv.Itoa(status))
	if value := bodyValue(body); value != nil {
		plain.WriteString(`,"b":`)
		plain.Write(value)
	}
	plain.WriteByte('}')

	n, err := e.store.NextOutCounter(ctx, cc.SID)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrSessionGone
	}
	return SealRecord(cc.s2c, n, ResponseAAD(cc.Counter), plain.Bytes())
}

// bodyValue returns the JSON encoding of the "b" member, or nil to omit it.
func bodyValue(body []byte) []byte {
	if len(body) == 0 {
		return nil
	}
	if json.Valid(body) {
		var compact bytes.Buffer
		if json.Compact(&compact, body) == nil {
			v := compact.Bytes()
			if bytes.Equal(v, []byte("null")) || bytes.Equal(v, []byte(`""`)) {
				return nil
			}
			return v
		}
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(string(body)) // invalid UTF-8 becomes U+FFFD, as in the reference
	return bytes.TrimRight(out.Bytes(), "\n")
}

// CORSHeaders returns the CORS headers for the tunnel endpoints; empty when the origin is not
// allowed.
func (e *Engine) CORSHeaders(origin string) map[string]string {
	h := map[string]string{}
	if origin == "" || len(e.cors.AllowedOrigins) == 0 {
		return h
	}
	any := contains(e.cors.AllowedOrigins, "*")
	if !any && !contains(e.cors.AllowedOrigins, origin) {
		return h
	}
	if any && !e.cors.AllowCredentials {
		h["Access-Control-Allow-Origin"] = "*"
	} else {
		h["Access-Control-Allow-Origin"] = origin
	}
	h["Vary"] = "Origin"
	if e.cors.AllowCredentials {
		h["Access-Control-Allow-Credentials"] = "true"
	}
	return h
}

var preflightHeaders = map[string]string{
	"Access-Control-Allow-Methods": "POST",
	"Access-Control-Allow-Headers": "Content-Type, X-PQ-Session",
	"Access-Control-Max-Age":       "600",
}
