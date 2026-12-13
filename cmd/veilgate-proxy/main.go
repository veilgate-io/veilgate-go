// Command veilgate-proxy terminates the Veilgate tunnel in front of any HTTP backend.
//
// The public web server (nginx, Apache, Caddy, HAProxy) forwards /pq/ to this process. It
// answers POST /pq/open and POST /pq/call, restores each inner request and sends it as plain
// HTTP to VEILGATE_UPSTREAM, then seals the upstream response into one record. The endpoint
// paths, the session header and the handshake member names are all configurable.
//
// Run `veilgate-proxy -h` for every setting. Tokens and secrets are read from the environment
// or from files, never from flags, and are never logged.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/veilgate-io/veilgate-go/internal/proxy"
)

// version is set at build time with -ldflags "-X main.version=v1.2.3".
var version = ""

func buildVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

// healthCheck probes a running instance, for container health checks: the image has no shell
// and no curl.
func healthCheck(listen string) int {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "veilgate-proxy: bad listen address")
		return 2
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	res, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, "veilgate-proxy: unhealthy:", err)
		return 1
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "veilgate-proxy: unhealthy: status", res.StatusCode)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run())
}

func run() int {
	cfg, err := proxy.Load(os.Args[1:], os.Getenv, os.ReadFile, os.Stderr)
	if errors.Is(err, proxy.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "veilgate-proxy: configuration:\n%v\n", err)
		return 2
	}
	if cfg.ShowVersion {
		fmt.Println("veilgate-proxy", buildVersion())
		return 0
	}
	if cfg.HealthCheck {
		return healthCheck(cfg.Listen)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	handler, err := proxy.New(cfg, logger)
	if err != nil {
		logger.Error("cannot start", "error", err.Error())
		return 2
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      cfg.UpstreamTimeout + 30*time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	upstream := "(none)"
	if cfg.Upstream != nil {
		upstream = cfg.Upstream.String()
	}
	logger.Info("veilgate-proxy starting",
		"version", buildVersion(), "listen", cfg.Listen, "upstream", upstream,
		"base_path", cfg.BasePath, "min_level", cfg.MinLevel, "enabled", cfg.Enabled,
		"internal_header", cfg.InternalHeader, "internal_secret_set", cfg.InternalSecret != "",
		"client_ip_header", cfg.ClientIPHeader)
	if !cfg.Enabled {
		logger.Warn("VEILGATE_ENABLED=false: the tunnel endpoints are off, every request gets 404")
	} else {
		if len(cfg.Token) < 16 {
			logger.Warn("the token is shorter than 16 characters: use a long random value")
		}
		if cfg.InternalSecret == "" {
			logger.Info("no internal secret set: the upstream cannot tell tunnelled requests from plaintext ones")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()

	select {
	case err := <-failed:
		logger.Error("listener failed", "error", err.Error())
		return 1
	case <-ctx.Done():
	}
	stop()
	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Warn("shutdown incomplete", "error", err.Error())
		return 1
	}
	return 0
}
