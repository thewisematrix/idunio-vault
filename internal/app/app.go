package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/benbjohnson/litestream"

	"github.com/thewisematrix/idunio-vault/internal/backup"
	"github.com/thewisematrix/idunio-vault/internal/clientauth"
	"github.com/thewisematrix/idunio-vault/internal/config"
	"github.com/thewisematrix/idunio-vault/internal/httpapi"
	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/objectstore"
	"github.com/thewisematrix/idunio-vault/internal/ratelimit"
	"github.com/thewisematrix/idunio-vault/internal/store"
	"github.com/thewisematrix/idunio-vault/internal/vault"
)

const (
	creationRateDivisor          = 10
	creationBurst                = 10
	replicationMaximumSilence    = 2 * time.Minute
	accessLogVerificationEntries = 10000
)

var ErrStopRequested = errors.New("stop requested during start-up")

func StopRequestedDuringStart(ctx context.Context, err error) error {
	if err == nil || ctx.Err() == nil || errors.Is(err, ErrStopRequested) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrStopRequested, err)
}

type Dependencies struct {
	Objects               objectstore.ObjectStore
	ObjectPrefix          string
	DatabaseReplicaClient litestream.ReplicaClient
	LeaseOptions          backup.LeaseOptions
	Now                   func() time.Time
	ReadFile              func(string) ([]byte, error)
}

func DependenciesFromTargets(targets backup.Targets) Dependencies {
	return Dependencies{Objects: targets.Objects, ObjectPrefix: targets.ObjectPrefix, DatabaseReplicaClient: targets.DatabaseReplicaClient}
}

type Options struct {
	Config       config.Config
	Dependencies Dependencies
	Logger       *slog.Logger
	ReportPhase  func(phase string)
	WaitForLease bool
}

type Instance struct {
	Handler  http.Handler
	Service  *vault.Service
	Store    *store.Store
	Verifier *clientauth.Verifier

	cfg          config.Config
	dependencies Dependencies
	logger       *slog.Logger
	lease        *backup.InstanceLease
	databasePath string
	keyHealth    vault.KeyHealth
	now          func() time.Time
	startedAt    time.Time

	replicationMutex sync.Mutex
	replication      *backup.DatabaseReplication

	warningsMutex sync.Mutex
	warnings      map[string]string

	anchors              *backup.AccessLogAnchors
	anchorMutex          sync.Mutex
	lastAnchoredEntryID  int64
	lastAnchoredEntryMAC []byte
	lastAnchorAt         time.Time

	backgroundCancel context.CancelFunc
	backgroundDone   sync.WaitGroup
	closeOnce        sync.Once
	closeErr         error
}

type creationLimiter struct {
	limiter *ratelimit.PerKeyLimiter
}

func (c creationLimiter) AllowCreation(clientKeyID string) bool {
	return c.limiter.Allow(clientKeyID)
}

func DatabasePath(cfg config.Config) string {
	return filepath.Join(cfg.DataDir, store.DatabaseFileName)
}

func Start(ctx context.Context, options Options) (*Instance, error) {
	instance, err := start(ctx, options)
	return instance, StopRequestedDuringStart(ctx, err)
}

func start(ctx context.Context, options Options) (*Instance, error) {
	cfg := options.Config
	dependencies := options.Dependencies
	logger := options.Logger
	reportPhase := options.ReportPhase
	if reportPhase == nil {
		reportPhase = func(string) {}
	}
	now := dependencies.Now
	if now == nil {
		now = time.Now
	}
	startedAt := now()
	if dependencies.LeaseOptions.Now == nil {
		dependencies.LeaseOptions.Now = now
	}

	keyring, err := keywrap.NewKeyring(cfg.MasterKeys)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory %q: %w", cfg.DataDir, err)
	}

	reportPhase("acquiring the instance lease")
	lease := backup.NewInstanceLease(dependencies.Objects, dependencies.ObjectPrefix, dependencies.LeaseOptions)
	if options.WaitForLease {
		err = lease.AcquireWaiting(ctx, logger)
	} else {
		err = lease.TryAcquire(ctx)
	}
	if err != nil {
		return nil, err
	}
	instance := &Instance{
		cfg:          cfg,
		dependencies: dependencies,
		logger:       logger,
		lease:        lease,
		databasePath: DatabasePath(cfg),
		now:          now,
		startedAt:    startedAt,
		warnings:     map[string]string{},
		anchors:      backup.NewAccessLogAnchors(dependencies.Objects, dependencies.ObjectPrefix),
	}
	if err := instance.start(ctx, keyring, reportPhase); err != nil {
		instance.releaseLease()
		return nil, err
	}
	return instance, nil
}

func (i *Instance) start(ctx context.Context, keyring *keywrap.Keyring, reportPhase func(string)) error {
	databaseExisted, err := fileExists(i.databasePath)
	if err != nil {
		return err
	}
	if !databaseExisted {
		reportPhase("restoring the database from the bucket")
		i.logger.Info("database file not found; restoring from the backup bucket", "database_path", i.databasePath)
		restored, err := backup.RestoreDatabase(ctx, i.dependencies.DatabaseReplicaClient, i.databasePath)
		if err != nil {
			return err
		}
		i.logger.Info("database restore finished", "restored_from_replica", restored)
	}

	reportPhase("opening the database")
	dataStore, err := store.Open(ctx, i.databasePath, keyring)
	if err != nil {
		return err
	}
	i.Store = dataStore
	limiter := creationLimiter{limiter: ratelimit.NewPerKeyLimiter(max(float64(i.cfg.RateLimitPerSecond)/creationRateDivisor, 0.1), creationBurst, 10000)}
	i.Service = vault.NewService(dataStore, keyring, backup.NewTenantKeyObjects(i.dependencies.Objects, i.dependencies.ObjectPrefix), limiter, i.logger)

	reportPhase("reconciling the database with the tenant key objects in the bucket")
	result, err := i.Service.ReconcileTenantKeysWithBackup(ctx)
	if err != nil {
		_ = dataStore.Close()
		return fmt.Errorf("reconcile the database with the tenant key backup objects: %w", err)
	}
	i.logger.Info("database reconciled with tenant key backup objects",
		"matched_count", result.MatchedCount,
		"imported_from_backup_count", result.ImportedFromBackupCount,
		"backup_objects_written_count", result.BackupObjectsWrittenCount,
		"uncommitted_orphan_count", len(result.UncommittedOrphanKeyIDs))

	reportPhase("verifying the tenant keys")
	i.keyHealth, err = i.Service.VerifyAllTenantKeys(ctx)
	if err != nil {
		_ = dataStore.Close()
		return err
	}
	if i.keyHealth.NeedingRewrapCount > 0 {
		i.setWarning("rewrap", fmt.Sprintf("%d tenant keys are wrapped by an older master key; run rewrap-master-key", i.keyHealth.NeedingRewrapCount))
		i.logger.Warn("tenant keys need rewrap", "count", i.keyHealth.NeedingRewrapCount)
	}

	reportPhase("starting the database replication")
	replication, err := backup.StartDatabaseReplication(ctx, i.dependencies.DatabaseReplicaClient, i.databasePath)
	if err != nil {
		_ = dataStore.Close()
		return err
	}
	i.replication = replication

	i.Verifier = clientauth.NewVerifier(i.cfg.ClientKeys, i.now, i.startedAt)
	i.Handler = httpapi.NewHandler(httpapi.Options{
		Service:            i.Service,
		Verifier:           i.Verifier,
		RateLimitPerSecond: i.cfg.RateLimitPerSecond,
		Readiness:          i.Readiness,
		Logger:             i.logger,
	})
	return nil
}

func (i *Instance) setWarning(key, message string) {
	i.warningsMutex.Lock()
	defer i.warningsMutex.Unlock()
	if message == "" {
		delete(i.warnings, key)
		return
	}
	i.warnings[key] = message
}

func (i *Instance) currentWarnings() []string {
	i.warningsMutex.Lock()
	defer i.warningsMutex.Unlock()
	warnings := make([]string, 0, len(i.warnings))
	for _, message := range i.warnings {
		warnings = append(warnings, message)
	}
	return warnings
}

type replicationReport struct {
	Running                 bool    `json:"running"`
	Healthy                 bool    `json:"healthy"`
	LastSuccessfulSyncAt    string  `json:"last_successful_sync_at,omitempty"`
	SecondsSinceLastSuccess float64 `json:"seconds_since_last_success"`
}

type readinessReport struct {
	Status                  string            `json:"status"`
	Reason                  string            `json:"reason,omitempty"`
	InstanceLeaseHeld       bool              `json:"instance_lease_held"`
	TenantKeyCreation       string            `json:"tenant_key_creation"`
	DatabaseReplication     replicationReport `json:"database_replication"`
	TenantKeysNeedingRewrap int               `json:"tenant_keys_needing_rewrap"`
	PendingCommitMarkers    int               `json:"pending_commit_markers"`
	LastAccessLogAnchorAt   string            `json:"last_access_log_anchor_at,omitempty"`
	DataDirectoryFreeBytes  uint64            `json:"data_directory_free_bytes"`
	Warnings                []string          `json:"warnings"`
}

func (i *Instance) replicationReport() replicationReport {
	i.replicationMutex.Lock()
	defer i.replicationMutex.Unlock()
	if i.replication == nil {
		return replicationReport{}
	}
	health := i.replication.Health(i.now(), replicationMaximumSilence)
	report := replicationReport{Running: true, Healthy: health.Healthy, SecondsSinceLastSuccess: health.SinceLastSuccess.Seconds()}
	if !health.LastSuccessfulAt.IsZero() {
		report.LastSuccessfulSyncAt = health.LastSuccessfulAt.UTC().Format(time.RFC3339)
	}
	return report
}

func (i *Instance) Readiness(ctx context.Context) (bool, any) {
	report := readinessReport{
		Status:                  "ready",
		InstanceLeaseHeld:       i.lease.Held(),
		TenantKeyCreation:       "available",
		DatabaseReplication:     i.replicationReport(),
		TenantKeysNeedingRewrap: i.keyHealth.NeedingRewrapCount,
		PendingCommitMarkers:    i.Service.PendingCommitMarkerCount(),
		Warnings:                i.currentWarnings(),
	}
	if i.Service.CreationsPaused() {
		report.TenantKeyCreation = "paused"
	}
	if lastAnchorAt := i.lastAccessLogAnchorAt(); !lastAnchorAt.IsZero() {
		report.LastAccessLogAnchorAt = lastAnchorAt.UTC().Format(time.RFC3339)
	}
	if free, err := freeDiskBytes(i.cfg.DataDir); err == nil {
		report.DataDirectoryFreeBytes = free
		if free < lowDiskSpaceBytes {
			report.Warnings = append(report.Warnings, fmt.Sprintf("the data directory has only %d bytes free", free))
		}
	}
	if !report.DatabaseReplication.Healthy {
		report.Warnings = append(report.Warnings, "the database replication to the bucket is not succeeding")
	}
	switch {
	case i.Store.Ping(ctx) != nil:
		report.Reason = "the database is not reachable"
	case !report.InstanceLeaseHeld:
		report.Reason = "this instance does not hold the instance lease on the backup bucket"
	case !report.DatabaseReplication.Healthy:
		report.Reason = "the database replication to the bucket is not healthy"
	}
	if report.Reason != "" {
		report.Status = "not_ready"
		return false, report
	}
	return true, report
}

func (i *Instance) ForceDatabaseSnapshot(ctx context.Context) error {
	i.replicationMutex.Lock()
	defer i.replicationMutex.Unlock()
	if i.replication == nil {
		return errors.New("database replication is not running")
	}
	return i.replication.ForceSnapshot(ctx)
}

func (i *Instance) SyncDatabaseReplica(ctx context.Context) error {
	i.replicationMutex.Lock()
	defer i.replicationMutex.Unlock()
	if i.replication == nil {
		return errors.New("database replication is not running")
	}
	return i.replication.SyncNow(ctx)
}

func (i *Instance) handleLeaseExpired() {
	i.logger.Error("the instance lease could not be renewed before it expired; pausing tenant key creation, access log anchors and the database replication until the bucket is reachable again")
	i.Service.PauseCreations(true)
	i.setWarning("lease", "the instance lease on the backup bucket could not be renewed; tenant key creation, access log anchors and database replication are paused")
	i.replicationMutex.Lock()
	defer i.replicationMutex.Unlock()
	if i.replication != nil {
		if err := i.replication.Abandon(); err != nil {
			i.logger.Error("database replication did not stop cleanly", "error", err)
		}
		i.replication = nil
	}
}

func (i *Instance) handleLeaseRegained(ctx context.Context) {
	i.replicationMutex.Lock()
	defer i.replicationMutex.Unlock()
	if i.replication == nil {
		replication, err := backup.StartDatabaseReplication(ctx, i.dependencies.DatabaseReplicaClient, i.databasePath)
		if err != nil {
			i.logger.Error("database replication could not restart after the instance lease was renewed", "error", err)
			return
		}
		i.replication = replication
	}
	i.Service.PauseCreations(false)
	i.setWarning("lease", "")
	i.logger.Info("instance lease renewed again; tenant key creation, access log anchors and database replication resumed")
}

func (i *Instance) RunBackgroundJobs(onFatal func(error)) {
	ctx, cancel := context.WithCancel(context.Background())
	i.backgroundCancel = cancel
	i.backgroundDone.Add(1)
	go func() {
		defer i.backgroundDone.Done()
		i.lease.Maintain(ctx, backup.LeaseEvents{
			OnExpired:    i.handleLeaseExpired,
			OnRegained:   func() { i.handleLeaseRegained(ctx) },
			OnTakenOver:  onFatal,
			OnRenewError: func(err error) { i.logger.Warn("instance lease renewal failed", "error", err) },
		})
	}()
	i.every(ctx, time.Minute, i.retryCommitMarkers)
	i.every(ctx, time.Hour, i.enforceAccessLogRetention)
	i.every(ctx, time.Minute, i.checkReplicationHealth)
	i.every(ctx, i.accessLogAnchorInterval(), i.anchorAccessLogInBackground)
	if i.cfg.ClientPublicKeysFile != "" {
		i.every(ctx, 15*time.Second, i.reloadClientPublicKeysFunc())
	}
	i.backgroundDone.Add(1)
	go func() {
		defer i.backgroundDone.Done()
		i.verifyRecentAccessLog(ctx)
		i.enforceAccessLogRetention(ctx)
	}()
}

func (i *Instance) every(ctx context.Context, interval time.Duration, job func(context.Context)) {
	i.backgroundDone.Add(1)
	go func() {
		defer i.backgroundDone.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				job(ctx)
			}
		}
	}()
}

func (i *Instance) retryCommitMarkers(ctx context.Context) {
	if i.Service.PendingCommitMarkerCount() == 0 {
		return
	}
	if err := i.Service.RetryCommitMarkers(ctx); err != nil {
		i.logger.Warn("commit markers of tenant key backup objects are still pending", "error", err)
	}
}

func (i *Instance) checkReplicationHealth(_ context.Context) {
	report := i.replicationReport()
	if report.Running && !report.Healthy {
		i.logger.Error("database replication to the bucket has not succeeded recently", "seconds_since_last_success", report.SecondsSinceLastSuccess)
	}
}

func (i *Instance) reloadClientPublicKeysFunc() func(context.Context) {
	readFile := i.dependencies.ReadFile
	if readFile == nil {
		readFile = os.ReadFile
	}
	var lastContent string
	return func(_ context.Context) {
		content, err := readFile(i.cfg.ClientPublicKeysFile)
		if err != nil {
			i.logger.Error("client public keys file could not be read; keeping the keys already loaded", "path", i.cfg.ClientPublicKeysFile)
			return
		}
		if string(content) == lastContent {
			return
		}
		clientKeys, err := config.ParseClientPublicKeys(string(content))
		if err != nil {
			i.logger.Error("client public keys file is invalid; keeping the keys already loaded", "path", i.cfg.ClientPublicKeysFile, "error", err)
			return
		}
		if lastContent != "" {
			i.logger.Info("client public keys reloaded", "path", i.cfg.ClientPublicKeysFile, "client_key_count", len(clientKeys))
		}
		lastContent = string(content)
		i.Verifier.ReplaceClientKeys(clientKeys)
	}
}

func (i *Instance) ReloadClientPublicKeys(ctx context.Context) {
	i.reloadClientPublicKeysFunc()(ctx)
}

func (i *Instance) verifyRecentAccessLog(ctx context.Context) {
	verification, err := i.Store.VerifyAccessLog(ctx, accessLogVerificationEntries)
	if err != nil {
		i.logger.Error("access log verification failed to run", "error", err)
		return
	}
	if !verification.Intact() {
		i.setWarning("access_log", fmt.Sprintf("%d recent access log entries fail their integrity check; run verify-access-log", len(verification.MismatchedEntryIDs)))
		i.logger.Error("recent access log entries fail their integrity check", "entry_ids", verification.MismatchedEntryIDs)
	}
}

func (i *Instance) enforceAccessLogRetention(ctx context.Context) {
	cutoff := i.now().AddDate(0, 0, -i.cfg.AccessLogRetentionDays)
	var total int64
	for ctx.Err() == nil {
		deleted, err := i.Store.DeleteAccessLogBefore(ctx, cutoff, 1000)
		if err != nil {
			i.logger.Error("access log retention failed", "error", err)
			return
		}
		total += deleted
		if deleted < 1000 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if total > 0 {
		i.logger.Info("expired access log entries deleted", "deleted_count", total, "retention_days", i.cfg.AccessLogRetentionDays)
	}
}

func (i *Instance) releaseLease() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := i.lease.Release(ctx); err != nil {
		i.logger.Warn("instance lease was not released; the next instance waits for it to expire", "error", err)
	}
}

func (i *Instance) Close(ctx context.Context) error {
	i.closeOnce.Do(func() {
		if i.backgroundCancel != nil {
			i.backgroundCancel()
		}
		i.backgroundDone.Wait()
		anchorContext, cancelAnchor := context.WithTimeout(context.WithoutCancel(ctx), finalAnchorTimeout)
		if err := i.AnchorAccessLog(anchorContext); err != nil {
			i.logger.Warn("the final access log anchor could not be written", "error", err)
		}
		cancelAnchor()
		storeErr := i.Store.Close()
		var replicationErr error
		i.replicationMutex.Lock()
		if i.replication != nil {
			replicationErr = i.replication.Close(ctx)
			i.replication = nil
		}
		i.replicationMutex.Unlock()
		i.releaseLease()
		i.closeErr = errors.Join(storeErr, replicationErr)
	})
	return i.closeErr
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("check database file %q: %w", path, err)
}
