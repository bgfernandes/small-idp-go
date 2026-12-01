package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bgfernandes/small-idp-go/internal/config"
	"github.com/bgfernandes/small-idp-go/internal/httpapi"
	"github.com/bgfernandes/small-idp-go/internal/jwk"
	"github.com/bgfernandes/small-idp-go/internal/postgres"
	"github.com/bgfernandes/small-idp-go/internal/web"
)

func main() {
	if err := run(); err != nil {
		slog.Error("server failed", slog.Any("err", err))
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	key, err := jwk.Generate()
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}

	db, err := postgres.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			slog.Error("close database", slog.Any("err", err))
		}
	}()

	if err := postgres.RunMigrations(ctx, db); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}

	clientStore := postgres.NewClientStore(db)

	apiServer, err := httpapi.NewServer(
		httpapi.Config{
			AccessTokenLifetime: cfg.AccessTokenLifetime,
			ClientAuthenticator: clientStore,
			Issuer:              cfg.Issuer,
			Key:                 key,
			Log:                 slog.With("component", "HttpApi"),
			Now:                 time.Now,
		},
	)
	if err != nil {
		return fmt.Errorf("new server: %w", err)
	}

	webServer, err := web.NewServer(
		web.Config{
			ClientGetter:      clientStore,
			Issuer:            cfg.Issuer,
			Log:               slog.With("component", "Web"),
			Now:               time.Now,
			SessionLifetime:   cfg.SessionLifetime,
			SessionStore:      postgres.NewSessionStore(db, time.Now),
			UserAuthenticator: postgres.NewUserStore(db, postgres.DefaultPasswordHashCost),
		},
	)
	if err != nil {
		return fmt.Errorf("new web server: %w", err)
	}

	mux := http.NewServeMux()
	apiServer.AddRoutes(mux)
	webServer.AddRoutes(mux)

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// Buffered channel to receive any errors from ListenAndServe
	listenAndServeErr := make(chan error, 1)

	slog.Info(
		"server is starting",
		slog.String("addr", cfg.Addr),
		slog.String("issuer", cfg.Issuer.String()),
	)

	go func() {
		if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			listenAndServeErr <- err
		}
	}()

	select {
	case err := <-listenAndServeErr:
		// ListenAndServe returned a non http.ErrServerClosed error
		return fmt.Errorf("listen and serve: %w", err)
	case <-ctx.Done():
		// Interrupt or SIGTERM received, gracefully shutdown the server
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}

		slog.Info("server shutdown")
		return nil
	}
}
