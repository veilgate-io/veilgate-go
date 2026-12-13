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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Protocol limits and defaults. MaxHelloBytes caps the plaintext open request. SessionHeader is
// the session header name earlier versions used; by default there is no session header now and
// the session id leads the call body (see Options.SessionHeader).
const (
	MaxHelloBytes = 16 * 1024
	SessionHeader = "X-PQ-Session"
)

var methods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}

// Headers a tunnelled request may not set: they describe the outer hop, not the inner request.
// The configured session header is refused too, dynamically, in Open.
var hopHeaders = map[string]bool{
	"host": true, "content-length": true, "transfer-encoding": true, "connection": true,
	"accept-encoding": true,
}

// Response headers that describe the inner hop: neither carried in the record nor copied outside.
var innerHopHeaders = map[string]bool{
	"content-length": true, "transfer-encoding": true, "content-encoding": true, "connection": true,
	"keep-alive": true, "trailer": true,
}

// MaxPreviousTokens is how many previous tokens are accepted during a token rotation.
const MaxPreviousTokens = 4

// HandshakeLimit bounds the handshakes answered per client. A handshake needs no token and costs
// a key operation and a stored session. Counted in memory, per process.
type HandshakeLimit struct {
	Max    int           // default 120; negative disables the limit
	Window time.Duration // default 1 minute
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

// Fields renames the JSON members of the plaintext handshake. It applies only to the open
// request and response and to the 426 renegotiation body; the encrypted records, the "error"
// member and every error code are fixed. The zero value of each field selects the default,
// which equals the field's default wire name (shown in parentheses). Client and server must be
// configured to match.
type Fields struct {
	V      string // handshake version member (request & response); default "v"
	Suites string // offered suite ids, request array; default "suites"
	Suite  string // chosen suite id (response & 426 body); default "suite"
	Pk     string // base64 public key, request; default "pk"
	Sid    string // session id, response; default "sid"
	Ct     string // base64 ciphertext, response; default "ct"
}

func (f Fields) withDefaults() Fields {
	return Fields{
		V:      orString(f.V, "v"),
		Suites: orString(f.Suites, "suites"),
		Suite:  orString(f.Suite, "suite"),
		Pk:     orString(f.Pk, "pk"),
		Sid:    orString(f.Sid, "sid"),
		Ct:     orString(f.Ct, "ct"),
	}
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
	// BasePath is where the open and call endpoints live. Default "/pq".
	BasePath string
	// OpenPath is the plaintext handshake segment appended to BasePath. Default "/open". A leading
	// slash is added if missing.
	OpenPath string
	// CallPath is the record segment appended to BasePath. Default "/call". A leading slash is
	// added if missing.
	CallPath string
	// SessionHeader names a request header that carries the session id on /call, compared
	// case-insensitively. Default: none, the session id is the first 16 bytes of the call body.
	SessionHeader string
	// ErrorCodes false makes the tunnel endpoints answer errors with a status and no body.
	// Default true.
	ErrorCodes *bool
	// InheritHeaders false gives the restored request only Host and the headers sent inside the
	// record; cookies and every other header of the outer request are dropped. Default true.
	InheritHeaders *bool
	// Compress lists patterns of paths whose responses are compressed before they are sealed. Do
	// not list paths whose response mixes a secret with input an attacker can choose.
	Compress []string
	// Fields renames the JSON members of the plaintext handshake. See Fields.
	Fields Fields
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
	// PreviousTokens are tokens still accepted while clients move to the current one (token
	// rotation), newest first. At most MaxPreviousTokens are used. Remove a token once no client
	// holds it any more.
	PreviousTokens []string
	// PreviousTokensFunc supplies the previous tokens instead of PreviousTokens.
	PreviousTokensFunc func(ctx context.Context) ([]string, error)
	// HandshakeLimit bounds the handshakes answered per client before 429 rate_limited.
	HandshakeLimit HandshakeLimit
	// Pad pads the plaintext of response records to a multiple of this many bytes, so the length
	// of a record shows only which block the response falls in. Default 256; negative turns
	// padding off.
	Pad int
	// OuterHeaders are the response headers of the application that stay on the outer response;
	// every other header travels inside the record. nil selects the default, {"Set-Cookie"}: a
	// browser stores a cookie only from a real response header. An empty, non-nil slice keeps
	// every header inside.
	OuterHeaders []string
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
	openPath    string
	callPath    string
	sessionHdr  string
	errorCodes  bool
	inherit     bool
	compress    *PathMatcher
	fields      Fields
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

	previousTokens func(ctx context.Context) ([]string, error)
	pad            int
	outerHeaders   map[string]bool
	handshakeMax   int
	handshakeFor   time.Duration
	handshakeMu    sync.Mutex
	handshakes     map[string]*handshakeWindow
}

type handshakeWindow struct {
	count   int
	resetAt time.Time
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
	e.openPath = base + pathSegment(o.OpenPath, "/open")
	e.callPath = base + pathSegment(o.CallPath, "/call")
	e.sessionHdr = strings.TrimSpace(o.SessionHeader)
	e.errorCodes = o.ErrorCodes == nil || *o.ErrorCodes
	e.inherit = o.InheritHeaders == nil || *o.InheritHeaders
	e.fields = o.Fields.withDefaults()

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
	if e.compress, err = NewPathMatcher(o.Compress); err != nil {
		return nil, fmt.Errorf("veilgate: Compress: %w", err)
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

	switch {
	case o.PreviousTokensFunc != nil:
		e.previousTokens = o.PreviousTokensFunc
	case len(o.PreviousTokens) > 0:
		previous := append([]string(nil), o.PreviousTokens...)
		e.previousTokens = func(context.Context) ([]string, error) { return previous, nil }
	}
	if e.pad = orInt(o.Pad, DefaultPad); e.pad < 0 {
		e.pad = 0
	}
	e.outerHeaders = map[string]bool{}
	outer := o.OuterHeaders
	if outer == nil {
		outer = []string{"Set-Cookie"}
	}
	for _, name := range outer {
		e.outerHeaders[strings.ToLower(strings.TrimSpace(name))] = true
	}
	e.handshakeMax = orInt(o.HandshakeLimit.Max, 120)
	e.handshakeFor = orDuration(o.HandshakeLimit.Window, time.Minute)
	e.handshakes = map[string]*handshakeWindow{}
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

func orString(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// pathSegment normalises a configured endpoint segment: the default is used when empty, and a
// leading slash is added so it joins cleanly onto the base path.
func pathSegment(v, def string) string {
	v = orString(strings.TrimSpace(v), def)
	if !strings.HasPrefix(v, "/") {
		v = "/" + v
	}
	return v
}

// Enabled reports whether the engine does anything at all.
func (e *Engine) Enabled() bool { return e.enabled }

// OpenPath is the plaintext handshake endpoint, e.g. "/pq/open".
func (e *Engine) OpenPath() string { return e.openPath }

// CallPath is the record endpoint, e.g. "/pq/call".
func (e *Engine) CallPath() string { return e.callPath }

// SessionHeader is the configured session header name; empty when the session id travels in the body.
func (e *Engine) SessionHeader() string { return e.sessionHdr }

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

// handshakeAllowed counts one handshake for the client and reports whether it is within the limit.
func (e *Engine) handshakeAllowed(client string) bool {
	if e.handshakeMax <= 0 {
		return true
	}
	now := time.Now()
	e.handshakeMu.Lock()
	defer e.handshakeMu.Unlock()
	if len(e.handshakes) >= 10000 {
		for k, w := range e.handshakes {
			if !w.resetAt.After(now) {
				delete(e.handshakes, k)
			}
		}
		if len(e.handshakes) >= 100000 {
			e.handshakes = map[string]*handshakeWindow{}
		}
	}
	w := e.handshakes[client]
	if w == nil || !w.resetAt.After(now) {
		w = &handshakeWindow{resetAt: now.Add(e.handshakeFor)}
		e.handshakes[client] = w
	}
	w.count++
	return w.count <= e.handshakeMax
}

// tokens returns the current token followed by the previous ones still accepted.
func (e *Engine) tokens(ctx context.Context) ([]string, error) {
	current, err := e.tokenFunc(ctx)
	if err != nil {
		return nil, fmt.Errorf("veilgate: token: %w", err)
	}
	out := []string{current}
	if e.previousTokens == nil {
		return out, nil
	}
	previous, err := e.previousTokens(ctx)
	if err != nil {
		return nil, fmt.Errorf("veilgate: previous tokens: %w", err)
	}
	for _, t := range previous {
		if t != "" && !contains(out, t) && len(out) <= MaxPreviousTokens {
			out = append(out, t)
		}
	}
	return out, nil
}

// sessionKey is the store key of the key set derived from the n-th token (0 = the current one).
func sessionKey(sid string, n int) string {
	if n == 0 {
		return sid
	}
	return sid + "~" + strconv.Itoa(n)
}

// Candidate is one key set a record of a session may be sealed with, under its store key.
type Candidate struct {
	Key     string
	Session *Session
}

// FindSession returns the key set of a session; empty when there is none.
func (e *Engine) FindSession(ctx context.Context, sid string) ([]Candidate, error) {
	// The handshake envelope has already settled which token the client holds: one key set, one lookup.
	const generations = 1
	var found []Candidate
	for n := 0; n < generations; n++ {
		key := sessionKey(sid, n)
		session, err := e.store.Find(ctx, key)
		if err != nil {
			return nil, err
		}
		if session != nil {
			found = append(found, Candidate{Key: key, Session: session})
		}
	}
	return found, nil
}

// Reply is an answer of the tunnel endpoints outside a record: a sealed handshake answer (Bytes),
// or a plaintext error (JSON; nil for the bare status when error codes are switched off).
type Reply struct {
	Status int
	JSON   map[string]any
	Bytes  []byte
}

func (e *Engine) errorReply(status int, code string) *Reply {
	if !e.errorCodes {
		return &Reply{Status: status}
	}
	return &Reply{Status: status, JSON: map[string]any{"error": code}}
}

// Hello answers POST on the open endpoint. body is the raw JSON request; client identifies the
// caller for the lockout. The request and response member names are the configured Fields. A
// non-nil error means the store or the token source failed.
func (e *Engine) Hello(ctx context.Context, body []byte, client string) (*Reply, error) {
	if locked, err := e.locked(ctx, client); err != nil {
		return nil, err
	} else if locked {
		return e.errorReply(http.StatusTooManyRequests, "locked"), nil
	}
	if !e.handshakeAllowed(client) {
		return e.errorReply(http.StatusTooManyRequests, "rate_limited"), nil
	}
	bad := e.errorReply(http.StatusBadRequest, "bad_request")
	if len(body) < MinEnvelope {
		return bad, nil
	}
	// The envelope opens only with a token this server accepts; which one tells us the client's token.
	tokens, err := e.tokens(ctx)
	if err != nil {
		return nil, err
	}
	var (
		token    string
		envelope EnvelopeKeys
		opened   []byte
		found    bool
	)
	for _, candidate := range tokens {
		keys, err := DeriveEnvelopeKeys(candidate)
		if err != nil {
			return nil, err
		}
		if plain, err := OpenEnvelope(keys.C2S, EnvelopeRequestAAD(), body); err == nil {
			token, envelope, opened, found = candidate, keys, plain, true
			break
		}
	}
	if !found {
		if _, err := e.store.RecordFailure(ctx, client, e.lockFor); err != nil {
			return nil, err
		}
		return e.errorReply(http.StatusUnauthorized, "unauthorized"), nil
	}
	sealed := func(status int, v map[string]any) (*Reply, error) {
		text, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		out, err := SealEnvelope(envelope.S2C, EnvelopeResponseAAD(body), PadJSON(text, e.pad))
		if err != nil {
			return nil, err
		}
		return &Reply{Status: status, Bytes: out}, nil
	}

	var parsed any
	dec := json.NewDecoder(bytes.NewReader(opened))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		return bad, nil
	}
	req, ok := parsed.(map[string]any)
	if !ok {
		return bad, nil
	}
	v, ok := req[e.fields.V].(json.Number)
	if !ok {
		return bad, nil
	}
	if f, err := v.Float64(); err != nil || f != Version {
		return bad, nil
	}
	list, ok := req[e.fields.Suites].([]any)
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
		return sealed(http.StatusUpgradeRequired, map[string]any{"error": "suite_required", e.fields.Suite: e.allowed[0]})
	}
	// The client sent the public key of its FIRST preference; if we chose another suite it must resend.
	if pick != offered[0] {
		return sealed(http.StatusUpgradeRequired, map[string]any{"error": "suite_required", e.fields.Suite: pick})
	}
	suite := SuiteByID(pick)
	pkText, _ := req[e.fields.Pk].(string)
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
	raw := make([]byte, SIDBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	sid := base64.RawURLEncoding.EncodeToString(raw)
	// The envelope has shown which token the client holds: one key set, derived from that token.
	keys, err := DeriveKeys(suite, shared, token, pk, ct)
	if err != nil {
		return nil, err
	}
	if err := e.store.Create(ctx, sid, Session{Suite: suite.ID, C2S: keys.C2S, S2C: keys.S2C, Chan: keys.Chan}, e.pendingTTL); err != nil {
		return nil, err
	}
	return sealed(http.StatusOK, map[string]any{
		e.fields.V: Version, e.fields.Suite: suite.ID, e.fields.Sid: sid, e.fields.Ct: base64.StdEncoding.EncodeToString(ct),
	})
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
	// compress: the client can read a compressed response and the path is declared compressible.
	compress bool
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
	Body    json.RawMessage   // compact JSON value, nil when the request has no JSON body
	// Raw is a body sent as bytes (a file, a multipart form), to hand on unchanged; nil otherwise.
	Raw []byte
}

type innerMessage struct {
	M json.RawMessage `json:"m"`
	P json.RawMessage `json:"p"`
	B json.RawMessage `json:"b"`
	H json.RawMessage `json:"h"`
	Z json.RawMessage `json:"z"`
}

// Open handles the record of POST {base}/call. It returns either a Call, or a Reply to send in
// plaintext (401 pq_session, 401 unauthorized, 409 pq_replay, 413 too_large, 429 locked,
// 400 bad_request). A non-nil error means the store failed.
func (e *Engine) Open(ctx context.Context, sid string, record []byte, client string) (*Call, *Reply, error) {
	if e.sessionHdr == "" {
		// No session header: the session id is the first 16 bytes of the body, the record follows.
		if len(record) > e.maxBodySize+MinRecord+SIDBytes {
			return nil, e.errorReply(http.StatusRequestEntityTooLarge, "too_large"), nil
		}
		sid = ""
		if len(record) >= SIDBytes {
			sid = base64.RawURLEncoding.EncodeToString(record[:SIDBytes])
			record = record[SIDBytes:]
		}
	}
	if sid == "" || len(sid) > 64 {
		return nil, e.errorReply(http.StatusUnauthorized, "pq_session"), nil
	}
	if locked, err := e.locked(ctx, client); err != nil {
		return nil, nil, err
	} else if locked {
		return nil, e.errorReply(http.StatusTooManyRequests, "locked"), nil
	}
	if len(record) > e.maxBodySize+MinRecord {
		return nil, e.errorReply(http.StatusRequestEntityTooLarge, "too_large"), nil
	}
	found, err := e.FindSession(ctx, sid)
	if err != nil {
		return nil, nil, err
	}
	if len(found) == 0 {
		return nil, e.errorReply(http.StatusUnauthorized, "pq_session"), nil
	}
	if len(record) < MinRecord {
		return nil, e.errorReply(http.StatusBadRequest, "bad_request"), nil
	}
	var (
		used    *Candidate
		counter uint64
		plain   []byte
	)
	for i := range found {
		if counter, plain, err = OpenRecord(found[i].Session.C2S, RequestAAD(), record); err == nil {
			used = &found[i]
			break
		}
	}
	if used == nil {
		// Wrong token or tampering. Never-authenticated sessions are burned; count the failure.
		for _, c := range found {
			if !c.Session.Authenticated {
				if err := e.store.Delete(ctx, c.Key); err != nil {
					return nil, nil, err
				}
			}
		}
		if _, err := e.store.RecordFailure(ctx, client, e.lockFor); err != nil {
			return nil, nil, err
		}
		return nil, e.errorReply(http.StatusUnauthorized, "unauthorized"), nil
	}
	// The client has shown which token it holds: the key sets of the other tokens are no longer needed.
	for _, c := range found {
		if c.Key != used.Key {
			if err := e.store.Delete(ctx, c.Key); err != nil {
				return nil, nil, err
			}
		}
	}
	fresh, err := e.store.AcceptCounter(ctx, used.Key, counter, e.seenMax, e.sessionTTL)
	if err != nil {
		return nil, nil, err
	}
	if !fresh {
		return nil, e.errorReply(http.StatusConflict, "pq_replay"), nil
	}
	call := &Call{Ctx: &CallContext{SID: used.Key, Counter: counter, s2c: used.Session.S2C}}

	var msg innerMessage
	head, raw, err := Unframe(plain)
	if err != nil || json.Unmarshal(head, &msg) != nil {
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
			sessionLower := strings.ToLower(e.sessionHdr)
			for k, v := range h {
				name := strings.ToLower(k)
				if hopHeaders[name] || name == sessionLower {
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
	if raw != nil {
		call.Raw = raw
	} else if !isNull(msg.B) {
		var compact bytes.Buffer
		if json.Compact(&compact, msg.B) == nil {
			call.Body = compact.Bytes()
		}
	}
	bare := path
	if i := strings.IndexByte(bare, '?'); i >= 0 {
		bare = bare[:i]
	}
	call.Ctx.compress = bytes.Equal(bytes.TrimSpace(msg.Z), []byte("1")) && e.compress.Match(bare)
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
	return e.SealWithHeaders(ctx, cc, status, body, nil)
}

// SplitHeaders sorts the application's response headers into those carried inside the record and
// those left on the outer response: the configured OuterHeaders, Vary and Access-Control-*.
// Headers that describe the inner hop (Content-Length, Content-Encoding ...) are in neither.
func (e *Engine) SplitHeaders(h http.Header) (inner, outer http.Header) {
	inner, outer = http.Header{}, http.Header{}
	for name, values := range h {
		lower := strings.ToLower(name)
		switch {
		case len(values) == 0 || innerHopHeaders[lower]:
		case e.outerHeaders[lower] || lower == "vary" || strings.HasPrefix(lower, "access-control-"):
			outer[name] = values
		default:
			inner[name] = values
		}
	}
	return inner, outer
}

// SealWithHeaders is Seal with the application's response headers carried inside the record as
// the "h" member: lower-case names, a header sent more than once as an array.
func (e *Engine) SealWithHeaders(ctx context.Context, cc *CallContext, status int, body []byte, headers http.Header) ([]byte, error) {
	var plain bytes.Buffer
	plain.WriteString(`{"s":`)
	plain.WriteString(strconv.Itoa(status))
	// JSON as its value, text as a string; a file or an image as the bytes themselves, behind the head.
	var raw []byte
	contentType := ""
	for name, values := range headers {
		if strings.EqualFold(name, "Content-Type") && len(values) > 0 {
			contentType = values[0]
		}
	}
	switch kind := kindOf(contentType, body); {
	case len(body) == 0:
	case kind == bodyBytes:
		raw = body
	case kind == bodyText:
		plain.WriteString(`,"b":`)
		plain.Write(jsonString(string(body)))
	default:
		if value := bodyValue(body); value != nil {
			plain.WriteString(`,"b":`)
			plain.Write(value)
		}
	}
	if len(headers) > 0 {
		merged := map[string][]string{}
		for name, values := range headers {
			lower := strings.ToLower(name)
			merged[lower] = append(merged[lower], values...)
		}
		names := make([]string, 0, len(merged))
		for name := range merged {
			names = append(names, name)
		}
		sort.Strings(names)
		plain.WriteString(`,"h":{`)
		for i, name := range names {
			if i > 0 {
				plain.WriteByte(',')
			}
			plain.Write(jsonString(name))
			plain.WriteByte(':')
			if values := merged[name]; len(values) == 1 {
				plain.Write(jsonString(values[0]))
			} else {
				plain.WriteByte('[')
				for j, v := range values {
					if j > 0 {
						plain.WriteByte(',')
					}
					plain.Write(jsonString(v))
				}
				plain.WriteByte(']')
			}
		}
		plain.WriteByte('}')
	}
	plain.WriteByte('}')

	n, err := e.store.NextOutCounter(ctx, cc.SID)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrSessionGone
	}
	message := plain.Bytes()
	if raw != nil {
		message = Frame(message, raw)
	}
	if cc.compress {
		message = Deflate(message)
	}
	return SealRecord(cc.s2c, n, ResponseAAD(cc.Counter), PadJSON(message, e.pad))
}

func jsonString(s string) []byte {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return bytes.TrimRight(out.Bytes(), "\n")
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

// preflightHeaders are the CORS preflight answer headers; the allowed request header reflects
// the configured session header name.
func (e *Engine) preflightHeaders() map[string]string {
	allowed := "Content-Type"
	if e.sessionHdr != "" {
		allowed += ", " + e.sessionHdr
	}
	return map[string]string{
		"Access-Control-Allow-Methods": "POST",
		"Access-Control-Allow-Headers": allowed,
		"Access-Control-Max-Age":       "600",
	}
}
