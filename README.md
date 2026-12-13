# veilgate-go

Veilgate is a post-quantum encrypted application-layer tunnel: every API call travels as an
AES-256-GCM record, keyed by a hybrid ML-KEM key exchange, inside ordinary HTTPS between the
browser and your server. It is a second layer under TLS, aimed at an attacker who records
traffic today to decrypt it once quantum computers can break classical key exchange.

This repository is the Go implementation of the server side:

- **`veilgate-proxy`** — a standalone reverse proxy that puts Veilgate in front of **any**
  backend. nginx, Apache httpd, Caddy or HAProxy forwards `/pq/` to it; it terminates the
  tunnel, restores each inner request (method, path and query, headers, body) and sends it as
  a plain HTTP request to your upstream, then seals the upstream response into one record.
  Your application needs no changes and can be written in any language.
- **package `veilgate`** — the same engine as `net/http` middleware, for Go applications.

The client is [`@veilgate-io/client`](https://github.com/veilgate-io/veilgate-js) (browsers and
Node). The wire protocol is specified in [veilgate-io/spec](https://github.com/veilgate-io/spec);
this implementation is checked against the known-answer vectors of the JavaScript reference.

| Suite | Key exchange | NIST level |
|---|---|---|
| `hybrid-768` (default) | ML-KEM-768 + X25519 (X-Wing) | 3 |
| `hybrid-1024` | ML-KEM-1024 + P-384 | 5 |

Both suites are hybrid: the session stays safe as long as either the classical curve or ML-KEM
holds. The cryptography comes from the Go standard library only (`crypto/mlkem`, `crypto/ecdh`,
`crypto/sha3`, `crypto/hkdf`, `crypto/aes`); the module has no dependencies. Go 1.24 or newer.

## How it fits together

```
browser ──HTTPS──> web server ──/pq/──> veilgate-proxy ──plain HTTP──> your application
 @veilgate-io/client   (TLS ends here)      127.0.0.1:8787    + internal header
```

1. `POST /pq/open` — the client sends an ML-KEM/curve public key, the proxy answers with a
   ciphertext. Both derive the record keys; the shared **token** salts the key schedule and is
   never sent.
2. `POST /pq/call` — each request is one encrypted record; the response comes back as one
   encrypted record bound to that request.

The plaintext handshake endpoint (`/open`), the record endpoint (`/call`), the session header
and the handshake JSON member names are configurable (see the table below); the defaults above
need no configuration. They only change how the handshake looks on the wire — client and server
must be set to match — and are not a substitute for the token or TLS.

A client that does not know the token cannot produce a record that opens (`401`), and repeated
failures from one address lock it out (`429`).

## Install

```sh
go install github.com/veilgate-io/veilgate-go/cmd/veilgate-proxy@latest
```

Or download a release binary (Linux, macOS, Windows; amd64 and arm64, with `checksums.txt`)
from the [releases page](https://github.com/veilgate-io/veilgate-go/releases), or use the
container image:

```sh
docker run --rm -p 127.0.0.1:8787:8787 \
  -e VEILGATE_TOKEN="$(cat token.txt)" \
  -e VEILGATE_UPSTREAM=http://host.docker.internal:8080 \
  ghcr.io/veilgate-io/veilgate-proxy:latest
```

## Quick start

```sh
export VEILGATE_TOKEN="$(openssl rand -base64 32)"      # give the same value to your clients
export VEILGATE_UPSTREAM=http://127.0.0.1:8080          # your application
veilgate-proxy                                          # listens on 127.0.0.1:8787
curl http://127.0.0.1:8787/healthz                      # {"status":"ok"}
```

Then forward `/pq/` from your web server to `127.0.0.1:8787` (examples below) and point the
client at it:

```js
import { VeilgateTunnel } from '@veilgate-io/client';

const api = new VeilgateTunnel({ baseUrl: '/pq', getToken: () => token });
const { status, body } = await api.call('POST', '/orders?draft=1', { sku: 'A-1' });
```

## Configuration

Every setting is an environment variable and a flag (`veilgate-proxy -h`); the flag wins.
The token and the internal secret are read from the environment or from a file, never from a
flag, and are never logged.

| Environment variable | Flag | Default | Meaning |
|---|---|---|---|
| `VEILGATE_TOKEN` | — | — | Shared access token. Required unless disabled. Use a long random value. |
| `VEILGATE_TOKEN_FILE` | `-token-file` | — | File holding the token (surrounding whitespace is trimmed). Takes precedence over `VEILGATE_TOKEN`. |
| `VEILGATE_UPSTREAM` | `-upstream` | — | Where restored requests go, e.g. `http://127.0.0.1:8080`. A path prefix is allowed. Required unless disabled. |
| `VEILGATE_LISTEN` | `-listen` | `127.0.0.1:8787` | Listen address. |
| `VEILGATE_BASE_PATH` | `-base-path` | `/pq` | Prefix of the open and call endpoints. |
| `VEILGATE_OPEN_PATH` | `-open-path` | `/open` | Handshake segment appended to the base path (full path `/pq/open`). |
| `VEILGATE_CALL_PATH` | `-call-path` | `/call` | Record segment appended to the base path (full path `/pq/call`). |
| `VEILGATE_SESSION_HEADER` | `-session-header` | — | Request header that carries the session id. Empty (the default): the id is the first 16 bytes of each call body and there is no header. |
| `VEILGATE_ERROR_CODES` | `-error-codes` | `true` | `false` answers the tunnel's own errors with the status and an empty body. |
| `VEILGATE_INHERIT_HEADERS` | `-inherit-headers` | `true` | `false` passes the upstream only the headers the client sent inside the tunnel; cookies of the outer request are dropped. |
| `VEILGATE_COMPRESS` | `-compress` | — | Comma-separated path patterns whose responses are compressed before they are encrypted. Never paths whose response mixes a secret with caller-chosen input (BREACH). |
| `VEILGATE_FIELD_V` | `-field-v` | `v` | Handshake JSON member for the protocol version (value stays `2`). |
| `VEILGATE_FIELD_SUITES` | `-field-suites` | `suites` | Handshake JSON member for the offered suites (request). |
| `VEILGATE_FIELD_SUITE` | `-field-suite` | `suite` | Handshake JSON member for the chosen suite (response and `426`). |
| `VEILGATE_FIELD_PK` | `-field-pk` | `pk` | Handshake JSON member for the base64 public key (request). |
| `VEILGATE_FIELD_SID` | `-field-sid` | `sid` | Handshake JSON member for the session id (response). |
| `VEILGATE_FIELD_CT` | `-field-ct` | `ct` | Handshake JSON member for the base64 ciphertext (response). |
| `VEILGATE_MIN_LEVEL` | `-min-level` | `3` | Minimum NIST level: `3` accepts both suites, `5` only `hybrid-1024` (clients offering less get `426`). |
| `VEILGATE_ENABLED` | `-enabled` | `true` | `false` switches the tunnel off (see below). |
| `VEILGATE_ALLOWED_ORIGINS` | `-allowed-origins` | — | Comma-separated CORS origins for the tunnel endpoints, or `*`. Not needed when the page and `/pq/` share an origin. |
| `VEILGATE_ALLOW_CREDENTIALS` | `-allow-credentials` | `false` | Send `Access-Control-Allow-Credentials: true`. |
| `VEILGATE_MAX_BODY_SIZE` | `-max-body-size` | `1048576` | Largest tunnelled request, bytes (`413` above it). |
| `VEILGATE_MAX_RESPONSE_SIZE` | `-max-response-size` | `8388608` | Largest upstream response, bytes (answered as `502` inside the tunnel above it). |
| `VEILGATE_UPSTREAM_TIMEOUT` | `-upstream-timeout` | `30s` | Time limit for one upstream request (`504` inside the tunnel). |
| `VEILGATE_INTERNAL_HEADER` | `-internal-header` | `X-Veilgate-Internal` | Header added to every forwarded request. |
| `VEILGATE_INTERNAL_SECRET` | — | — | Value of that header. Without it no header is added. |
| `VEILGATE_INTERNAL_SECRET_FILE` | `-internal-secret-file` | — | File holding the internal secret. |
| `VEILGATE_TRUSTED_PROXIES` | `-trusted-proxies` | `127.0.0.0/8,::1/128` | Addresses or CIDRs of your web servers. Only they are believed when they report a client address. |
| `VEILGATE_CLIENT_IP_HEADER` | `-client-ip-header` | `X-Forwarded-For` | Header in which a trusted proxy reports the client (`X-Real-IP`, `CF-Connecting-IP`, ...). |
| `VEILGATE_PRESERVE_HOST` | `-preserve-host` | `true` | Forward the original `Host` header instead of the upstream's. |
| `VEILGATE_LOCKOUT_MAX_FAILURES` | `-lockout-max-failures` | `10` | Failed records per client address before `429`. `0` or negative disables. |
| `VEILGATE_LOCKOUT_DURATION` | `-lockout-duration` | `15m` | Length of the lockout window. |
| `VEILGATE_SESSION_TTL` | `-session-ttl` | `24h` | Idle lifetime of a session. |
| `VEILGATE_PREVIOUS_TOKENS` | — | — | Tokens still accepted while clients move to a new one, comma-separated, newest first. At most four. |
| `VEILGATE_PREVIOUS_TOKENS_FILE` | — | — | File holding the previous tokens, one per line. |
| `VEILGATE_HANDSHAKE_LIMIT` | `-handshake-limit` | `120` | Handshakes per client address and minute before `429 rate_limited`. `0` disables. |
| `VEILGATE_PAD` | `-pad` | `256` | Pads each response record to a multiple of this many bytes. `0` turns it off. |
| `VEILGATE_OUTER_HEADERS` | `-outer-headers` | `Set-Cookie` | Upstream response headers left on the outer response, comma-separated; `-` for none. Every other header travels inside the record. |

Other flags: `-version`, and `-healthcheck` (probes `GET /healthz` of the instance on the
listen address and exits 0 when healthy; the container image uses it because it has no shell).

### The client address

The lockout counts failures per client. Behind a web server the TCP peer is always the web
server, so the proxy takes the client address from `X-Forwarded-For` — but only when the peer
is one of `VEILGATE_TRUSTED_PROXIES`, and it reads the header from the right, skipping trusted
addresses, so a client cannot choose its own address by sending the header itself. Make sure
your web server sets or appends the real address (all four examples do).

### The internal header

With `VEILGATE_INTERNAL_SECRET` set, every request the proxy forwards carries
`X-Veilgate-Internal: <secret>`; a value sent by the client under that name is discarded. Your
web server or application can therefore tell a tunnelled request from a plaintext one and
refuse plaintext on sensitive paths. Treat the secret like a password: long, random, and
identical on the proxy and wherever it is checked.

### Switching it off per environment

Set `VEILGATE_ENABLED=false` to run an environment without the tunnel. The proxy then starts
without a token or upstream, `/pq/open` and `/pq/call` answer `404`, and `/healthz` keeps
working. On that environment also remove the tunnel-only rule from the web server (nothing
will carry the internal header) and create the client with `enabled: false`, which makes it
send ordinary requests through the same code path.

## Web server examples

The files in [`deploy/`](deploy) are complete, commented configurations. All four use the
same layout: the web server forwards `/pq/` to the proxy, and the proxy sends restored
requests **back to the web server** on a loopback-only listener
(`VEILGATE_UPSTREAM=http://127.0.0.1:8081`). Tunnelled requests therefore take exactly the
routing your site already has, and a path becomes tunnel-only by requiring the internal header.

If your application is a single HTTP server you can instead point `VEILGATE_UPSTREAM`
straight at it and check the header in the application.

**nginx** — [`deploy/nginx.conf`](deploy/nginx.conf)

```nginx
map $http_x_veilgate_internal $veilgate_tunnelled {
    default 0;
    "CHANGE-ME-long-random-internal-secret" 1;
}
server {
    listen 443 ssl;
    listen 127.0.0.1:8081;                      # veilgate-proxy forwards here
    location /pq/ {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
    location /auth/ {                           # tunnel-only
        if ($veilgate_tunnelled = 0) { return 403; }
        proxy_pass http://127.0.0.1:8080;
    }
    location / { proxy_pass http://127.0.0.1:8080; }
}
```

**Apache httpd** (mod_proxy) — [`deploy/apache.conf`](deploy/apache.conf)

```apache
ProxyPreserveHost On
ProxyPass        "/pq/" "http://127.0.0.1:8787/pq/"
ProxyPassReverse "/pq/" "http://127.0.0.1:8787/pq/"
<Location "/auth/">                             # tunnel-only
    Require expr "%{HTTP:X-Veilgate-Internal} == 'CHANGE-ME-long-random-internal-secret'"
</Location>
ProxyPass        "/" "http://127.0.0.1:8080/"
ProxyPassReverse "/" "http://127.0.0.1:8080/"
```

**Caddy** — [`deploy/Caddyfile`](deploy/Caddyfile)

```caddyfile
example.com {
	@plaintext_on_tunnel_only {
		path /auth /auth/*
		not header X-Veilgate-Internal {$VEILGATE_INTERNAL_SECRET}
	}
	route {
		respond @plaintext_on_tunnel_only 403
		reverse_proxy /pq/* 127.0.0.1:8787
		reverse_proxy 127.0.0.1:8080
	}
}
```

**HAProxy** — [`deploy/haproxy.cfg`](deploy/haproxy.cfg)

```haproxy
frontend web
    bind :443 ssl crt /etc/haproxy/certs/example.com.pem
    bind 127.0.0.1:8081                          # veilgate-proxy forwards here
    acl tunnel_only path_beg /auth/
    acl from_tunnel req.hdr(X-Veilgate-Internal) -m str "${VEILGATE_INTERNAL_SECRET}"
    http-request deny deny_status 403 if tunnel_only !from_tunnel
    use_backend veilgate if { path_beg /pq/ }
    default_backend app
```

Also in `deploy/`: [`veilgate-proxy.service`](deploy/veilgate-proxy.service), a sandboxed
systemd unit that receives the secrets as credentials, and
[`docker-compose.yml`](deploy/docker-compose.yml), Caddy + proxy + a demo application.

## What the upstream sees

- The inner method, path and query string, and the inner body with its `Content-Type`
  (`application/json` unless the client set another).
- The headers the client put inside the tunnel (for example `Authorization`), on top of the
  outer request's headers (cookies, `User-Agent`, `X-Forwarded-*`). Headers that describe the
  outer hop — `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Accept-Encoding`,
  and the session header, if one is configured — cannot be set from inside the tunnel. A body
  that is not JSON (a file, a multipart form) is passed on byte for byte.
- The internal header, when configured. Hop-by-hop headers are removed in both directions.

The upstream's status and body return inside the record: JSON as JSON, text as a string, anything
else (a file, an image) as the bytes it is. Redirects are not followed; they are returned to the client as they are. Upstream
response headers travel inside the record; only `Set-Cookie` (or what `VEILGATE_OUTER_HEADERS` names)
stays on the outer response, because a browser stores a cookie only from a real header.

A response must fit in one record, whatever its type (JSON, text, a file): it is held in memory
once, up to `VEILGATE_MAX_RESPONSE_SIZE`. Responses that never end (SSE) do not go through the
tunnel; serve those on paths the client sends outside it.

## Endpoints and status codes

| Request | Answer |
|---|---|
| `GET /healthz` | `200 {"status":"ok"}` |
| `POST /pq/open` | `200` handshake · `400 bad_request` · `426 suite_required` · `429 locked` |
| `POST /pq/call` | `200` sealed record · `401 pq_session` (unknown or expired session) · `401 unauthorized` (record does not open: wrong token or tampering) · `409 pq_replay` · `413 too_large` · `429 locked` |
| anything else | `404` — the proxy never relays a plaintext request |

Errors of your application, a missing route (`404`) or an unreachable upstream (`502`, `504`)
are answered **inside** the tunnel, as the status of the sealed response.

## Library usage (Go applications)

```go
package main

import (
	"log"
	"net/http"
	"os"

	veilgate "github.com/veilgate-io/veilgate-go"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/login", login)       // an ordinary handler
	mux.HandleFunc("GET /products", products)

	protect := veilgate.Middleware(veilgate.Options{
		Token:          os.Getenv("VEILGATE_TOKEN"),
		ProtectedPaths: []string{"/auth/**"},           // a bare 403 in plaintext
		Enabled:        veilgate.Bool(os.Getenv("VEILGATE_ENABLED") != "false"),
	})
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", protect(mux)))
}
```

A tunnelled call is restored in place, so routing, other middleware and handlers see an
ordinary request; whatever they write is buffered and returned as one sealed record.
`veilgate.Tunnelled(r)` tells a handler whether the request came through the tunnel.

`Options` mirrors the JavaScript server: `Enabled`, `Token` or `TokenFunc`, `BasePath`,
`OpenPath` (default `/open`), `CallPath` (default `/call`), `SessionHeader` (default none: the
session id leads the call body), `ErrorCodes`, `InheritHeaders`, `Compress`, `Fields` (rename the handshake JSON members `v`/`suites`/`suite`/`pk`/`sid`/`ct`),
`MinLevel`, `ProtectedPaths` (`/auth/**` is `/auth` and everything below it, `*` is one path
segment), `Store`, `SessionTTL`, `PendingTTL`, `SeenMax`, `MaxBodySize`, `Lockout`, `CORS`,
`ClientKey`, `PreviousTokens` (token rotation), `HandshakeLimit` (default 120 per minute and
client, answered `429 rate_limited`), `Pad` (default 256 bytes, negative for none) and
`OuterHeaders` (default `Set-Cookie`; every other response header travels inside the record). `OpenPath`, `CallPath`, `SessionHeader` and `Fields` only change names on the wire; the client must be configured to match. Behind a reverse proxy set
`ClientKey` to return the client address your proxy reports, otherwise every client shares one
lockout counter.

WebSockets through the tunnel (`/pq/ws`, SPEC §13) are not served by this module or by
`veilgate-proxy` yet; the JavaScript and Java servers serve them.

`veilgate.New(options)` returns the `Engine` (`Hello`, `Open`, `Seal`, `SealWithHeaders`,
`SplitHeaders`) for other frameworks,
and `SessionStore` is the interface to implement for sessions shared between instances.

## Security notes

- **Keep TLS.** Veilgate adds a layer inside HTTPS; it does not replace it. The page and the
  client JavaScript are delivered by TLS alone.
- **Run the proxy on loopback or a private network**, behind the web server that terminates
  TLS. Between the proxy and your upstream the request is plain HTTP by design. Do not expose
  port 8787 to the internet.
- **Sessions live in memory.** Run one proxy instance, or use sticky routing by client address
  when you run several. A
  restart drops the sessions; clients handshake again on their next call.
- **Make sensitive paths tunnel-only**, otherwise the same endpoint is still reachable in
  plaintext and the tunnel protects only the clients that choose it.
- **The token is a shared secret**, not a user credential: everyone who has the client
  configuration has it. It keeps out clients that were never given it; keep authenticating
  users inside the tunnel as before. Rotate it by restarting the proxy with a new value.
- **Limit request rates at the web server.** The lockout counts failed records; it is not a
  rate limiter, and handshakes are not counted.
- Tokens, keys, paths and bodies are never written to the log.

## Development

```sh
go vet ./...
go test -race ./...
```

`testdata/vectors.json` holds the known-answer vectors generated by the JavaScript reference
implementation: key schedule, a request record to open, a response record to reproduce, and a
key pair and ciphertext that pin the hybrid combiners byte for byte.

## Licence

[Apache-2.0](LICENSE)
