package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	veilgate "github.com/veilgate-io/veilgate-go"
)

// Headers that describe one hop and are never forwarded (RFC 9110 §7.6.1).
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// Proxy terminates the tunnel and forwards restored requests upstream.
type Proxy struct {
	cfg    *Config
	engine *veilgate.Engine
	client *http.Client
	log    *slog.Logger
	http.Handler
}

// New builds the proxy handler: GET /healthz, the tunnel endpoints, 404 for everything else.
func New(cfg *Config, logger *slog.Logger) (*Proxy, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	p := &Proxy{cfg: cfg, log: logger}
	var err error
	p.engine, err = veilgate.New(veilgate.Options{
		Enabled:       veilgate.Bool(cfg.Enabled),
		Token:         cfg.Token,
		BasePath:      cfg.BasePath,
		OpenPath:      cfg.OpenPath,
		CallPath:      cfg.CallPath,
		SessionHeader: cfg.SessionHeader,
		Fields: veilgate.Fields{
			V: cfg.FieldV, Suites: cfg.FieldSuites, Suite: cfg.FieldSuite,
			Pk: cfg.FieldPk, Sid: cfg.FieldSid, Ct: cfg.FieldCt,
		},
		MinLevel:    cfg.MinLevel,
		MaxBodySize: cfg.MaxBodySize,
		SessionTTL:  cfg.SessionTTL,
		Lockout:     veilgate.Lockout{MaxFailures: cfg.LockoutMaxFailures, Duration: cfg.LockoutDuration},
		CORS:        veilgate.CORS{AllowedOrigins: cfg.AllowedOrigins, AllowCredentials: cfg.AllowCredentials},
		ClientKey:   p.ClientIP,

		PreviousTokens: cfg.PreviousTokens,
		Pad:            zeroOff(cfg.Pad),
		OuterHeaders:   cfg.OuterHeaders,
		ErrorCodes:     veilgate.Bool(cfg.ErrorCodes),
		InheritHeaders: veilgate.Bool(cfg.InheritHeaders),
		Compress:       cfg.Compress,
		HandshakeLimit: veilgate.HandshakeLimit{Max: zeroOff(cfg.HandshakeLimit)},
	})
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy:                 nil, // the upstream is reached directly, never through HTTP_PROXY
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		DisableCompression:    true, // bodies are sealed as they are; no transparent gzip
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: cfg.UpstreamTimeout,
	}
	p.client = &http.Client{
		Transport: transport,
		Timeout:   cfg.UpstreamTimeout,
		// A redirect is the application's answer: it travels back through the tunnel untouched.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	tunnel := p.engine.Middleware(http.HandlerFunc(p.forward))
	p.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			writeJSON(w, http.StatusOK, `{"status":"ok"}`)
			return
		}
		tunnel.ServeHTTP(w, r)
	})
	return p, nil
}

// zeroOff maps the configuration's "0 = off" to the library's "negative = off" (0 there selects
// the default).
func zeroOff(v int) int {
	if v == 0 {
		return -1
	}
	return v
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// forward sends a restored request upstream. Only tunnelled requests get here with the mark
// set; a plaintext request to the proxy has nothing to see.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request) {
	if !veilgate.Tunnelled(r) || p.cfg.Upstream == nil {
		writeJSON(w, http.StatusNotFound, `{"error":"not_found"}`)
		return
	}
	target := *p.cfg.Upstream
	if prefix := strings.TrimRight(target.Path, "/"); prefix == "" {
		target.Path, target.RawPath = r.URL.Path, r.URL.RawPath
	} else {
		target.RawPath = strings.TrimRight(target.EscapedPath(), "/") + r.URL.EscapedPath()
		target.Path = prefix + r.URL.Path
	}
	target.RawQuery = r.URL.RawQuery

	ctx, cancel := context.WithTimeout(r.Context(), p.cfg.UpstreamTimeout)
	defer cancel()
	out, err := http.NewRequestWithContext(ctx, r.Method, target.String(), r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, `{"error":"bad_request"}`)
		return
	}
	out.ContentLength = r.ContentLength
	if r.ContentLength == 0 {
		out.Body = http.NoBody
	}
	copyHeaders(out.Header, r.Header)
	if p.cfg.PreserveHost {
		out.Host = r.Host
	}
	if out.Header.Get("X-Forwarded-For") == "" {
		out.Header.Set("X-Forwarded-For", p.ClientIP(r))
	}
	if out.Header.Get("X-Forwarded-Host") == "" && r.Host != "" {
		out.Header.Set("X-Forwarded-Host", r.Host)
	}
	// The mark that lets the upstream refuse plaintext hits on tunnel-only paths. Whatever the
	// client sent under this name is dropped first.
	out.Header.Del(p.cfg.InternalHeader)
	if p.cfg.InternalSecret != "" {
		out.Header.Set(p.cfg.InternalHeader, p.cfg.InternalSecret)
	}

	res, err := p.client.Do(out)
	if err != nil {
		timeout := errors.Is(err, context.DeadlineExceeded)
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			timeout = true
		}
		// url.Error carries the full URL, which is tunnel plaintext: log the cause only.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		if r.Context().Err() == nil {
			p.log.Warn("upstream request failed", "timeout", timeout, "cause", err.Error())
		}
		if timeout {
			writeJSON(w, http.StatusGatewayTimeout, `{"error":"gateway_timeout"}`)
		} else {
			writeJSON(w, http.StatusBadGateway, `{"error":"bad_gateway"}`)
		}
		return
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, p.cfg.MaxResponseSize+1))
	if err != nil {
		p.log.Warn("upstream response could not be read")
		writeJSON(w, http.StatusBadGateway, `{"error":"bad_gateway"}`)
		return
	}
	if int64(len(body)) > p.cfg.MaxResponseSize {
		p.log.Warn("upstream response exceeds the size limit", "limit", p.cfg.MaxResponseSize)
		writeJSON(w, http.StatusBadGateway, `{"error":"upstream_too_large"}`)
		return
	}
	copyHeaders(w.Header(), res.Header)
	w.Header().Del("Content-Length")
	w.WriteHeader(res.StatusCode)
	_, _ = w.Write(body)
}

// copyHeaders copies end-to-end headers, leaving out hop-by-hop ones and those named by
// Connection.
func copyHeaders(dst, src http.Header) {
	skip := map[string]bool{}
	for _, h := range hopByHop {
		skip[h] = true
	}
	for _, v := range src.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				skip[http.CanonicalHeaderKey(name)] = true
			}
		}
	}
	for k, v := range src {
		if !skip[http.CanonicalHeaderKey(k)] {
			dst[k] = append([]string(nil), v...)
		}
	}
}

// ClientIP returns the address the lockout is keyed by: the TCP peer, or, when the peer is a
// trusted proxy, the address that proxy reports in the configured header.
func (p *Proxy) ClientIP(r *http.Request) string {
	peerText := veilgate.RemoteIP(r)
	peer, err := netip.ParseAddr(peerText)
	if err != nil || p.cfg.ClientIPHeader == "" || !p.trusted(peer) {
		return peerText
	}
	var entries []string
	for _, v := range r.Header.Values(p.cfg.ClientIPHeader) {
		entries = append(entries, strings.Split(v, ",")...)
	}
	// Walk from the nearest hop outwards: the first address that is not one of our own proxies
	// is the client. Anything further left was supplied by the client and proves nothing.
	client := peer
	for i := len(entries) - 1; i >= 0; i-- {
		addr, ok := parseAddr(entries[i])
		if !ok {
			break
		}
		client = addr
		if !p.trusted(addr) {
			break
		}
	}
	return client.String()
}

func (p *Proxy) trusted(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, prefix := range p.cfg.TrustedProxies {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func parseAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().WithZone(""), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone(""), true
	}
	return netip.Addr{}, false
}
