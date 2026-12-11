package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/conn-castle/agent-access/relay"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	devAuth := flag.Bool("dev-auth", false, "enable local dev auth endpoints (/v1/dev/session, unverified Apple/App Store dev tokens, and DELETE /v1/account)")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if *devAuth {
		logger.Warn("dev-auth enabled: unverified dev session, Apple/App Store dev tokens, and DELETE /v1/account endpoints are active; do not use in production")
	}
	cfg := relay.DefaultConfig()
	cfg.EnableDevAuth = *devAuth

	srv := relay.NewServer(relay.NewMemoryStore(), relay.RealClock{}, nil, logger, cfg)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go srv.RunScheduler(ctx)

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	logger.Info("agent-access relay listening",
		slog.String("addr", *addr),
		slog.Bool("dev_auth", *devAuth),
	)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("relay server failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
