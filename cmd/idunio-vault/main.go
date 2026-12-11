package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/admincli"
	"github.com/thewisematrix/idunio-vault/internal/app"
	"github.com/thewisematrix/idunio-vault/internal/backup"
	"github.com/thewisematrix/idunio-vault/internal/clientauth"
	"github.com/thewisematrix/idunio-vault/internal/config"
	"github.com/thewisematrix/idunio-vault/internal/httpapi"
	"github.com/thewisematrix/idunio-vault/internal/tlsserver"
)

const (
	shutdownTimeout = 60 * time.Second
	usage           = `idunio-vault: key service that keeps index, encryption and quarantine keys per tenant, wrapped by a master key, and hands them, sealed, to signed clients.

Usage:
  idunio-vault serve                 Start the HTTPS API (restores the database from the bucket when the file is missing).
  idunio-vault rewrap-master-key     Rewrap every tenant key with the current master key; needs the serve process stopped.
  idunio-vault verify-access-log     Check the integrity chain of the whole access log and the newest anchor in the bucket (read-only).
  idunio-vault generate-client-key   Print a new client key pair; the private line goes to stdout only.
  idunio-vault admin <command>       Provision tenants and rotate their keys through the API with a :write client key; run "idunio-vault admin help".

Configuration comes from the environment; see the README for every variable.
`
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, logger))
}

func run(arguments []string, output, errorOutput io.Writer, logger *slog.Logger) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(arguments) > 0 && arguments[0] == "admin" {
		return admincli.Run(ctx, arguments[1:], admincli.Environment{Getenv: os.Getenv, ReadFile: os.ReadFile, Output: output, ErrorOutput: errorOutput})
	}
	if len(arguments) != 1 {
		fmt.Fprint(errorOutput, usage)
		return 2
	}

	var err error
	switch arguments[0] {
	case "serve":
		err = serve(ctx, logger)
	case "rewrap-master-key":
		err = rewrapMasterKey(ctx, logger)
	case "verify-access-log":
		err = verifyAccessLog(ctx, output)
	case "generate-client-key":
		err = generateClientKey(output, errorOutput)
	case "help", "-h", "--help":
		fmt.Fprint(output, usage)
		return 0
	default:
		fmt.Fprint(errorOutput, usage)
		return 2
	}
	if err != nil {
		logger.Error("idunio-vault stopped with an error", "command", arguments[0], "error", err)
		return 1
	}
	return 0
}

func loadConfig(logger *slog.Logger) (config.Config, error) {
	cfg, err := config.Load(os.Getenv, os.ReadFile)
	_ = os.Unsetenv(config.EnvMasterKeys)
	if err != nil {
		return config.Config{}, err
	}
	for _, warning := range config.SecretFileWarnings(cfg) {
		logger.Warn(warning)
	}
	return cfg, nil
}

func loadDependencies(ctx context.Context, cfg config.Config) (app.Dependencies, error) {
	targets, err := backup.NewTargets(ctx, cfg)
	if err != nil {
		return app.Dependencies{}, err
	}
	return app.DependenciesFromTargets(targets), nil
}

func serve(ctx context.Context, logger *slog.Logger) error {
	cfg, err := loadConfig(logger)
	if err != nil {
		return err
	}
	if cfg.AllowPlaintextHTTP && !cfg.TLSEnabled() {
		logger.Warn("serving plain HTTP because VAULT_ALLOW_PLAINTEXT_HTTP=true; a proxy or service mesh in front of the vault must terminate TLS")
	}
	if cfg.AllowPlaintextHTTP && cfg.BackupEndpoint != "" {
		logger.Warn("VAULT_ALLOW_PLAINTEXT_HTTP=true also allows an http:// backup endpoint")
	}

	var tlsConfig *tls.Config
	if cfg.TLSEnabled() {
		reloader, err := tlsserver.NewCertificateReloader(cfg.TLSCertFile, cfg.TLSKeyFile, logger)
		if err != nil {
			return err
		}
		if tlsConfig, err = tlsserver.ServerConfig(reloader, cfg.TLSClientCAFile); err != nil {
			return err
		}
	}

	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.ListenAddr, err)
	}
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	gate := httpapi.NewStartupGate(logger)
	server := &http.Server{
		Handler:           gate,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	serverErrors := make(chan error, 1)
	go func() {
		logger.Info("idunio-vault listening while it starts", "listen_addr", cfg.ListenAddr, "tls_enabled", cfg.TLSEnabled(), "client_certificates_required", cfg.TLSClientCAFile != "", "backup_scheme", cfg.Backup.Scheme, "backup_bucket", cfg.Backup.Bucket, "current_master_key_id", cfg.MasterKeys[0].ID)
		serverErrors <- server.Serve(listener)
	}()

	fatal := make(chan error, 1)
	var instance *app.Instance
	startErr := app.StopRequestedDuringStart(ctx, func() error {
		dependencies, err := loadDependencies(ctx, cfg)
		if err != nil {
			return err
		}
		instance, err = app.Start(ctx, app.Options{
			Config:       cfg,
			Dependencies: dependencies,
			Logger:       logger,
			ReportPhase:  gate.SetPhase,
			WaitForLease: true,
		})
		return err
	}())
	if startErr == nil {
		instance.RunBackgroundJobs(func(err error) {
			select {
			case fatal <- err:
			default:
			}
		})
		gate.Open(instance.Handler)
		logger.Info("idunio-vault ready")
	}

	serveErr := startErr
	if errors.Is(startErr, app.ErrStopRequested) {
		logger.Info("shutdown signal received during start-up", "detail", startErr.Error())
		serveErr = nil
	} else if serveErr == nil {
		select {
		case err := <-serverErrors:
			if !errors.Is(err, http.ErrServerClosed) {
				serveErr = fmt.Errorf("http server: %w", err)
			}
		case err := <-fatal:
			serveErr = err
		case <-ctx.Done():
			logger.Info("shutdown signal received")
		}
	}

	shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := server.Shutdown(shutdownContext); err != nil {
		serveErr = errors.Join(serveErr, fmt.Errorf("shut down http server: %w", err))
	}
	if instance != nil {
		if err := instance.Close(shutdownContext); err != nil {
			serveErr = errors.Join(serveErr, err)
		}
	}
	logger.Info("idunio-vault stopped")
	return serveErr
}

func rewrapMasterKey(ctx context.Context, logger *slog.Logger) error {
	cfg, err := loadConfig(logger)
	if err != nil {
		return err
	}
	dependencies, err := loadDependencies(ctx, cfg)
	if err != nil {
		return err
	}
	result, err := app.RewrapMasterKey(ctx, app.Options{Config: cfg, Dependencies: dependencies, Logger: logger})
	logger.Info("rewrap-master-key finished",
		"current_master_key_id", result.CurrentMasterKeyID,
		"rewrapped_count", result.RewrappedCount,
		"already_current_count", result.AlreadyCurrentCount,
		"succeeded", err == nil)
	return err
}

func verifyAccessLog(ctx context.Context, output io.Writer) error {
	cfg, err := config.Load(os.Getenv, os.ReadFile)
	_ = os.Unsetenv(config.EnvMasterKeys)
	if err != nil {
		return err
	}
	dependencies, err := loadDependencies(ctx, cfg)
	if err != nil {
		return err
	}
	report, err := app.VerifyAccessLog(ctx, cfg, dependencies)
	if err != nil {
		return err
	}
	chain := report.Chain
	fmt.Fprintf(output, "checked_entry_count=%d unsigned_entry_count=%d unverifiable_entry_count=%d unverifiable_master_key_ids=%v mismatched_entry_ids=%v\n",
		chain.CheckedEntryCount, chain.UnsignedEntryCount, chain.UnverifiableEntryCount, chain.UnverifiableMasterKeyIDs, chain.MismatchedEntryIDs)
	if report.AnchorFound {
		fmt.Fprintf(output, "anchor_status=%s anchor_signature_checked=%t anchored_at=%s anchored_head_entry_id=%d newest_entry_id=%d\n",
			report.Anchor.Status, report.Anchor.SignatureChecked, report.Anchor.AnchoredAt.UTC().Format(time.RFC3339), report.Anchor.AnchorHeadEntryID, report.Anchor.NewestEntryID)
	} else {
		fmt.Fprintln(output, "anchor_status=no_anchor_in_bucket")
	}
	if !chain.Intact() {
		return fmt.Errorf("%d access log entries fail their integrity check", len(chain.MismatchedEntryIDs))
	}
	if !report.Intact() {
		return fmt.Errorf("the access log does not match the newest anchor in the bucket (%s)", report.Anchor.Status)
	}
	return nil
}

func generateClientKey(output, errorOutput io.Writer) error {
	privateLine, publicLine, err := clientauth.GenerateClientKeys()
	if err != nil {
		return err
	}
	fmt.Fprintln(errorOutput, "WARNING: the private line below is a secret. Store it only where the client runs; the vault needs only the public line.")
	fmt.Fprintln(errorOutput, "Add the public line to VAULT_CLIENT_PUBLIC_KEYS as <client key id>=<public line>@<tenants> (read-only), <client key id>=<public line>@<tenants>:provision (also provisions tenants) or <client key id>=<public line>@<tenants>:write (also creates new generations)")
	fmt.Fprintf(output, "private=%s\npublic=%s\n", privateLine, publicLine)
	return nil
}
