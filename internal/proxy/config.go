// Package proxy implements veilgate-proxy: it terminates the Veilgate tunnel and forwards the
// restored requests to an upstream HTTP server.
package proxy

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the configuration of veilgate-proxy. Every setting has an environment variable and
// a flag; the flag wins.
type Config struct {
	Listen             string
	Upstream           *url.URL
	Token              string
	BasePath           string
	OpenPath           string
	CallPath           string
	SessionHeader      string
	FieldV             string
	FieldSuites        string
	FieldSuite         string
	FieldPk            string
	FieldSid           string
	FieldCt            string
	MinLevel           int
	Enabled            bool
	AllowedOrigins     []string
	AllowCredentials   bool
	MaxBodySize        int
	MaxResponseSize    int64
	UpstreamTimeout    time.Duration
	TrustedProxies     []netip.Prefix
	ClientIPHeader     string
	InternalHeader     string
	InternalSecret     string
	PreserveHost       bool
	LockoutMaxFailures int
	LockoutDuration    time.Duration
	SessionTTL         time.Duration
	PreviousTokens     []string // tokens still accepted during a rotation, newest first
	Pad                int      // padding block of response records; 0 = no padding
	OuterHeaders       []string // response headers left on the outer response
	HandshakeLimit     int      // handshakes per client and minute; 0 = no limit
	ErrorCodes         bool     // false: tunnel errors are a bare status, no code
	InheritHeaders     bool     // false: only headers sent inside the record reach the upstream
	Compress           []string // patterns of paths whose responses are compressed before sealing
	ShowVersion        bool
	HealthCheck        bool // -healthcheck: probe a running instance and exit
}

// ErrHelp is returned by Load when -h was given; usage has already been printed.
var ErrHelp = flag.ErrHelp

func envBool(getenv func(string) string, name string, def bool) (bool, error) {
	v := strings.ToLower(strings.TrimSpace(getenv(name)))
	switch v {
	case "":
		return def, nil
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return def, fmt.Errorf("%s: not a boolean", name)
}

func envInt(getenv func(string) string, name string, def int64) (int64, error) {
	v := strings.TrimSpace(getenv(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def, fmt.Errorf("%s: not a number", name)
	}
	return n, nil
}

func envDuration(getenv func(string) string, name string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(getenv(name))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def, fmt.Errorf("%s: not a duration (use e.g. 30s, 15m, 24h)", name)
	}
	return d, nil
}

func envString(getenv func(string) string, name, def string) string {
	if v := strings.TrimSpace(getenv(name)); v != "" {
		return v
	}
	return def
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// secret returns the value of NAME, or the trimmed content of the file named by fileFlag or
// NAME_FILE. The file wins so that a container secret overrides a placeholder.
func secret(getenv func(string) string, readFile func(string) ([]byte, error), name, file string) (string, error) {
	if file == "" {
		file = strings.TrimSpace(getenv(name + "_FILE"))
	}
	if file != "" {
		b, err := readFile(file)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: cannot read the file", name)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return getenv(name), nil
}

// Load reads the configuration from flags and environment variables. usage receives the flag
// help. getenv and readFile are os.Getenv and os.ReadFile outside tests.
func Load(args []string, getenv func(string) string, readFile func(string) ([]byte, error), usage io.Writer) (*Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if readFile == nil {
		readFile = os.ReadFile
	}
	var errs []error
	note := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	b := func(name string, def bool) bool { v, err := envBool(getenv, name, def); note(err); return v }
	n := func(name string, def int64) int64 { v, err := envInt(getenv, name, def); note(err); return v }
	d := func(name string, def time.Duration) time.Duration {
		v, err := envDuration(getenv, name, def)
		note(err)
		return v
	}

	fs := flag.NewFlagSet("veilgate-proxy", flag.ContinueOnError)
	fs.SetOutput(usage)
	c := &Config{}
	var upstream, tokenFile, secretFile, origins, trusted string
	var maxBody, maxResponse int64
	var outerHeaders, compress string
	fs.BoolVar(&c.ErrorCodes, "error-codes", b("VEILGATE_ERROR_CODES", true), "name the error in plaintext tunnel errors; false answers with the status alone (VEILGATE_ERROR_CODES)")
	fs.BoolVar(&c.InheritHeaders, "inherit-headers", b("VEILGATE_INHERIT_HEADERS", true), "pass the outer request's headers (cookies included) to the upstream; false passes only those sent inside the record (VEILGATE_INHERIT_HEADERS)")
	fs.StringVar(&compress, "compress", envString(getenv, "VEILGATE_COMPRESS", ""), "comma-separated path patterns whose responses are compressed before sealing; never paths that mix a secret with attacker-chosen input (VEILGATE_COMPRESS)")
	fs.IntVar(&c.Pad, "pad", int(n("VEILGATE_PAD", 256)), "pad response records to a multiple of this many bytes; 0 turns padding off (VEILGATE_PAD)")
	fs.StringVar(&outerHeaders, "outer-headers", envString(getenv, "VEILGATE_OUTER_HEADERS", "Set-Cookie"), "comma-separated upstream response headers left on the outer response, - for none; the rest travel inside the record (VEILGATE_OUTER_HEADERS)")
	fs.IntVar(&c.HandshakeLimit, "handshake-limit", int(n("VEILGATE_HANDSHAKE_LIMIT", 120)), "handshakes per client and minute before 429; 0 disables (VEILGATE_HANDSHAKE_LIMIT)")
	fs.StringVar(&c.Listen, "listen", envString(getenv, "VEILGATE_LISTEN", "127.0.0.1:8787"), "address to listen on (VEILGATE_LISTEN)")
	fs.StringVar(&upstream, "upstream", envString(getenv, "VEILGATE_UPSTREAM", ""), "upstream base URL, e.g. http://127.0.0.1:8080 (VEILGATE_UPSTREAM)")
	fs.StringVar(&tokenFile, "token-file", "", "file holding the shared token (VEILGATE_TOKEN_FILE; or pass the token in VEILGATE_TOKEN)")
	fs.StringVar(&c.BasePath, "base-path", envString(getenv, "VEILGATE_BASE_PATH", "/pq"), "path prefix of the tunnel endpoints (VEILGATE_BASE_PATH)")
	fs.StringVar(&c.OpenPath, "open-path", envString(getenv, "VEILGATE_OPEN_PATH", "/open"), "plaintext handshake segment appended to the base path (VEILGATE_OPEN_PATH)")
	fs.StringVar(&c.CallPath, "call-path", envString(getenv, "VEILGATE_CALL_PATH", "/call"), "record segment appended to the base path (VEILGATE_CALL_PATH)")
	fs.StringVar(&c.SessionHeader, "session-header", envString(getenv, "VEILGATE_SESSION_HEADER", ""), "request header that carries the session id; empty: the id leads the call body (VEILGATE_SESSION_HEADER)")
	fs.StringVar(&c.FieldV, "field-v", envString(getenv, "VEILGATE_FIELD_V", "v"), "handshake JSON member for the version (VEILGATE_FIELD_V)")
	fs.StringVar(&c.FieldSuites, "field-suites", envString(getenv, "VEILGATE_FIELD_SUITES", "suites"), "handshake JSON member for the offered suites (VEILGATE_FIELD_SUITES)")
	fs.StringVar(&c.FieldSuite, "field-suite", envString(getenv, "VEILGATE_FIELD_SUITE", "suite"), "handshake JSON member for the chosen suite (VEILGATE_FIELD_SUITE)")
	fs.StringVar(&c.FieldPk, "field-pk", envString(getenv, "VEILGATE_FIELD_PK", "pk"), "handshake JSON member for the public key (VEILGATE_FIELD_PK)")
	fs.StringVar(&c.FieldSid, "field-sid", envString(getenv, "VEILGATE_FIELD_SID", "sid"), "handshake JSON member for the session id (VEILGATE_FIELD_SID)")
	fs.StringVar(&c.FieldCt, "field-ct", envString(getenv, "VEILGATE_FIELD_CT", "ct"), "handshake JSON member for the ciphertext (VEILGATE_FIELD_CT)")
	fs.IntVar(&c.MinLevel, "min-level", int(n("VEILGATE_MIN_LEVEL", 3)), "minimum NIST level: 3 or 5 (VEILGATE_MIN_LEVEL)")
	fs.BoolVar(&c.Enabled, "enabled", b("VEILGATE_ENABLED", true), "false switches the tunnel off: every request gets 404 (VEILGATE_ENABLED)")
	fs.StringVar(&origins, "allowed-origins", envString(getenv, "VEILGATE_ALLOWED_ORIGINS", ""), "comma-separated CORS origins, or * (VEILGATE_ALLOWED_ORIGINS)")
	fs.BoolVar(&c.AllowCredentials, "allow-credentials", b("VEILGATE_ALLOW_CREDENTIALS", false), "send Access-Control-Allow-Credentials (VEILGATE_ALLOW_CREDENTIALS)")
	fs.Int64Var(&maxBody, "max-body-size", n("VEILGATE_MAX_BODY_SIZE", 1<<20), "largest tunnelled request in bytes (VEILGATE_MAX_BODY_SIZE)")
	fs.Int64Var(&maxResponse, "max-response-size", n("VEILGATE_MAX_RESPONSE_SIZE", 8<<20), "largest upstream response in bytes (VEILGATE_MAX_RESPONSE_SIZE)")
	fs.DurationVar(&c.UpstreamTimeout, "upstream-timeout", d("VEILGATE_UPSTREAM_TIMEOUT", 30*time.Second), "time limit for one upstream request (VEILGATE_UPSTREAM_TIMEOUT)")
	fs.StringVar(&trusted, "trusted-proxies", envString(getenv, "VEILGATE_TRUSTED_PROXIES", "127.0.0.0/8,::1/128"), "comma-separated addresses or CIDRs whose client-IP header is believed (VEILGATE_TRUSTED_PROXIES)")
	fs.StringVar(&c.ClientIPHeader, "client-ip-header", envString(getenv, "VEILGATE_CLIENT_IP_HEADER", "X-Forwarded-For"), "header in which a trusted proxy reports the client address (VEILGATE_CLIENT_IP_HEADER)")
	fs.StringVar(&c.InternalHeader, "internal-header", envString(getenv, "VEILGATE_INTERNAL_HEADER", "X-Veilgate-Internal"), "header added to every forwarded request (VEILGATE_INTERNAL_HEADER)")
	fs.StringVar(&secretFile, "internal-secret-file", "", "file holding the value of the internal header (VEILGATE_INTERNAL_SECRET_FILE; or VEILGATE_INTERNAL_SECRET)")
	fs.BoolVar(&c.PreserveHost, "preserve-host", b("VEILGATE_PRESERVE_HOST", true), "forward the original Host header instead of the upstream's (VEILGATE_PRESERVE_HOST)")
	fs.IntVar(&c.LockoutMaxFailures, "lockout-max-failures", int(n("VEILGATE_LOCKOUT_MAX_FAILURES", 10)), "failed records per client before 429; negative disables (VEILGATE_LOCKOUT_MAX_FAILURES)")
	fs.DurationVar(&c.LockoutDuration, "lockout-duration", d("VEILGATE_LOCKOUT_DURATION", 15*time.Minute), "length of the lockout window (VEILGATE_LOCKOUT_DURATION)")
	fs.DurationVar(&c.SessionTTL, "session-ttl", d("VEILGATE_SESSION_TTL", 24*time.Hour), "idle lifetime of a session (VEILGATE_SESSION_TTL)")
	fs.BoolVar(&c.ShowVersion, "version", false, "print the version and exit")
	fs.BoolVar(&c.HealthCheck, "healthcheck", false, "probe GET /healthz of the instance on the listen address; exit 0 when healthy")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if c.ShowVersion || c.HealthCheck {
		return c, nil
	}

	var err error
	c.Token, err = secret(getenv, readFile, "VEILGATE_TOKEN", tokenFile)
	note(err)
	c.InternalSecret, err = secret(getenv, readFile, "VEILGATE_INTERNAL_SECRET", secretFile)
	note(err)
	c.AllowedOrigins = splitList(origins)
	// Previous tokens are secrets: environment or file only, one per line or comma-separated.
	previous, err := secret(getenv, readFile, "VEILGATE_PREVIOUS_TOKENS", "")
	note(err)
	c.PreviousTokens = splitList(strings.ReplaceAll(previous, "\n", ","))
	c.Compress = splitList(compress)
	c.OuterHeaders = []string{}
	if outerHeaders != "-" {
		c.OuterHeaders = append(c.OuterHeaders, splitList(outerHeaders)...)
	}
	if c.Pad < 0 || c.Pad > 65536 {
		note(errors.New("VEILGATE_PAD must be between 0 and 65536"))
	}
	if c.HandshakeLimit < 0 {
		note(errors.New("VEILGATE_HANDSHAKE_LIMIT must not be negative"))
	}

	if c.Enabled && c.Token == "" {
		note(errors.New("VEILGATE_TOKEN or VEILGATE_TOKEN_FILE is required (or set VEILGATE_ENABLED=false)"))
	}
	if c.MinLevel != 3 && c.MinLevel != 5 {
		note(errors.New("VEILGATE_MIN_LEVEL must be 3 or 5"))
	}
	if !strings.HasPrefix(c.BasePath, "/") {
		note(errors.New("VEILGATE_BASE_PATH must start with /"))
	}
	if maxBody <= 0 || maxBody > 1<<30 {
		note(errors.New("VEILGATE_MAX_BODY_SIZE must be between 1 and 1073741824"))
	}
	if maxResponse <= 0 {
		note(errors.New("VEILGATE_MAX_RESPONSE_SIZE must be positive"))
	}
	c.MaxBodySize, c.MaxResponseSize = int(maxBody), maxResponse
	if c.UpstreamTimeout <= 0 || c.LockoutDuration <= 0 || c.SessionTTL <= 0 {
		note(errors.New("timeouts and durations must be positive"))
	}
	if c.LockoutMaxFailures == 0 {
		c.LockoutMaxFailures = -1 // "0 failures allowed" can only mean: no lockout
	}

	switch {
	case upstream == "" && c.Enabled:
		note(errors.New("VEILGATE_UPSTREAM is required, e.g. http://127.0.0.1:8080"))
	case upstream != "":
		u, err := url.Parse(upstream)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			note(errors.New("VEILGATE_UPSTREAM must look like http://host:port[/prefix]"))
		} else {
			c.Upstream = u
		}
	}
	for _, p := range splitList(trusted) {
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			addr, err2 := netip.ParseAddr(p)
			if err2 != nil {
				note(fmt.Errorf("VEILGATE_TRUSTED_PROXIES: %q is not an address or CIDR", p))
				continue
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		c.TrustedProxies = append(c.TrustedProxies, prefix.Masked())
	}
	if c.InternalSecret != "" && !validToken(c.InternalHeader) {
		note(errors.New("VEILGATE_INTERNAL_HEADER is not a valid header name"))
	}
	if strings.ContainsAny(c.InternalSecret, "\r\n") {
		note(errors.New("VEILGATE_INTERNAL_SECRET must be a single line"))
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return c, nil
}

func validToken(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
