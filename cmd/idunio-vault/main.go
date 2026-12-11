package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/app"
	"github.com/thewisematrix/idunio-vault/internal/backup"
	"github.com/thewisematrix/idunio-vault/internal/config"
)

const (
	shutdownTimeout = 60 * time.Second
	usage           = `idunio-vault: key service that creates data keys and keeps them wrapped by a master key.

Usage:
  idunio-vault serve               Start the HTTP API (restores the database from the bucket when the file is missing).
  idunio-vault rewrap-master-key   Rewrap every data key with the current master key (the first in VAULT_MASTER_KEYS).

Configuration comes from the environment; see the README for every variable.
`
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	os.Exit(run(os.Args[1:], os.Stderr, logger))
}

func run(arguments []string, usageOutput io.Writer, logger *slog.Logger) int {
	if len(arguments) != 1 {
		fmt.Fprint(usageOutput, usage)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch arguments[0] {
	case "serve":
		err = serve(ctx, logger)
	case "rewrap-master-key":
		err = rewrapMasterKey(ctx, logger)
	case "help", "-h", "--help":
		fmt.Fprint(usageOutput, usage)
		return 0
	default:
		fmt.Fprint(usageOutput, usage)
		return 2
	}
	if err != nil {
		logger.Error("idunio-vault stopped with an error", "command", arguments[0], "error", err)
		return 1
	}
	return 0
}

func loadDependencies(ctx context.Context) (config.Config, app.Dependencies, error) {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return config.Config{}, app.Dependencies{}, err
	}
	targets, err := backup.NewTargets(ctx, cfg)
	if err != nil {
		return config.Config{}, app.Dependencies{}, err
	}
	return cfg, app.DependenciesFromTargets(targets), nil
}

func serve(ctx context.Context, logger *slog.Logger) error {
	cfg, dependencies, err := loadDependencies(ctx)
	if err != nil {
		return err
	}
	instance, err := app.Start(ctx, cfg, dependencies, logger)
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           instance.Handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	serverErrors := make(chan error, 1)
	go func() {
		logger.Info("idunio-vault listening", "listen_addr", cfg.ListenAddr, "tls_enabled", cfg.TLSEnabled(), "backup_scheme", cfg.Backup.Scheme, "backup_bucket", cfg.Backup.Bucket, "current_master_key_id", cfg.MasterKeys[0].ID)
		if cfg.TLSEnabled() {
			serverErrors <- server.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
			return
		}
		serverErrors <- server.ListenAndServe()
	}()

	var serveErr error
	select {
	case err := <-serverErrors:
		if !errors.Is(err, http.ErrServerClosed) {
			serveErr = fmt.Errorf("http server: %w", err)
		}
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	}

	shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := server.Shutdown(shutdownContext); err != nil {
		serveErr = errors.Join(serveErr, fmt.Errorf("shut down http server: %w", err))
	}
	if err := instance.Close(shutdownContext); err != nil {
		serveErr = errors.Join(serveErr, err)
	}
	logger.Info("idunio-vault stopped")
	return serveErr
}

func rewrapMasterKey(ctx context.Context, logger *slog.Logger) error {
	cfg, dependencies, err := loadDependencies(ctx)
	if err != nil {
		return err
	}
	result, err := app.RewrapMasterKey(ctx, cfg, dependencies, logger)
	logger.Info("rewrap-master-key finished",
		"current_master_key_id", result.CurrentMasterKeyID,
		"rewrapped_count", result.RewrappedCount,
		"already_current_count", result.AlreadyCurrentCount,
		"succeeded", err == nil)
	return err
}
