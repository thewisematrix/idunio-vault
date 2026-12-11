package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	fakeCurrentMasterKey  = "Y3VycmVudC1tYXN0ZXIta2V5LTMyLWJ5dGVzLWxvbmc="
	fakePreviousMasterKey = "cHJldmlvdXMtbWFzdGVyLWtleS0zMi1ieXRlLWxvbmc="
	fakeAccessToken       = "fake-client-access-token-0123456789abcdef"
	fakeOtherAccessToken  = "fake-other-access-token-0123456789abcdef"
)

func environment(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func noFiles(string) ([]byte, error) {
	return nil, errors.New("no files in this test")
}

func files(contents map[string]string) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		content, found := contents[path]
		if !found {
			return nil, os.ErrNotExist
		}
		return []byte(content), nil
	}
}

func validEnvironment() map[string]string {
	return map[string]string{
		EnvMasterKeys:   "current:" + fakeCurrentMasterKey + ",previous:" + fakePreviousMasterKey,
		EnvAccessTokens: "app:" + fakeAccessToken + ",reporting:" + fakeOtherAccessToken,
		EnvBackupURL:    "s3://vault-backups/production/",
		EnvTLSCertFile:  "/tls/tls.crt",
		EnvTLSKeyFile:   "/tls/tls.key",
	}
}

func TestLoadAppliesDefaultsAndParsesEntries(t *testing.T) {
	cfg, err := Load(environment(validEnvironment()), noFiles)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.ListenAddr != DefaultListenAddr || cfg.DataDir != DefaultDataDir {
		t.Fatalf("defaults not applied: listen %q data dir %q", cfg.ListenAddr, cfg.DataDir)
	}
	if cfg.BackupRequestTimeout != DefaultBackupRequestTimeout || cfg.RateLimitPerSecond != DefaultRateLimitPerSecond || cfg.AccessLogRetentionDays != DefaultAccessLogRetentionDays {
		t.Fatalf("limit defaults not applied: %+v", cfg)
	}
	if cfg.AllowPlaintextHTTP || !cfg.TLSEnabled() {
		t.Fatal("TLS must be enabled and plaintext refused by default")
	}
	if len(cfg.MasterKeys) != 2 || cfg.MasterKeys[0].ID != "current" || cfg.MasterKeys[1].ID != "previous" {
		t.Fatalf("master keys parsed in wrong order: %+v", cfg.MasterKeys)
	}
	expected, _ := base64.StdEncoding.DecodeString(fakeCurrentMasterKey)
	if !bytes.Equal(cfg.MasterKeys[0].Material, expected) {
		t.Fatal("current master key material was not decoded")
	}
	if len(cfg.AccessTokens) != 2 || cfg.AccessTokens[0].ID != "app" || cfg.AccessTokens[0].Token != fakeAccessToken {
		t.Fatalf("access tokens parsed wrong")
	}
	if cfg.Backup != (BackupLocation{Scheme: BackupSchemeS3, Bucket: "vault-backups", Prefix: "production"}) {
		t.Fatalf("backup location parsed wrong: %+v", cfg.Backup)
	}
	if scope := cfg.ScopeOf("app"); !scope.AllTenants || scope.ReadOnly {
		t.Fatalf("token without scope entry must reach every tenant with write access: %+v", scope)
	}
}

func TestLoadReadsSecretsFromFiles(t *testing.T) {
	values := validEnvironment()
	delete(values, EnvMasterKeys)
	delete(values, EnvAccessTokens)
	values[EnvMasterKeysFile] = "/run/secrets/master-keys"
	values[EnvAccessTokensFile] = "/run/secrets/access-tokens"
	cfg, err := Load(environment(values), files(map[string]string{
		"/run/secrets/master-keys":   "current:" + fakeCurrentMasterKey + "\n",
		"/run/secrets/access-tokens": "app:" + fakeAccessToken + "\n",
	}))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if len(cfg.MasterKeys) != 1 || len(cfg.AccessTokens) != 1 || cfg.AccessTokensFile != "/run/secrets/access-tokens" {
		t.Fatalf("secrets not read from files: %+v", cfg)
	}
}

func TestLoadParsesAccessTokenScopes(t *testing.T) {
	values := validEnvironment()
	values[EnvAccessTokenScopes] = "app=acme|globex; reporting=*:read"
	cfg, err := Load(environment(values), noFiles)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	app := cfg.ScopeOf("app")
	if app.AllTenants || app.ReadOnly || !app.AllowsTenant("acme") || !app.AllowsTenant("globex") || app.AllowsTenant("initech") {
		t.Fatalf("app scope parsed wrong: %+v", app)
	}
	reporting := cfg.ScopeOf("reporting")
	if !reporting.AllTenants || !reporting.ReadOnly {
		t.Fatalf("reporting scope parsed wrong: %+v", reporting)
	}
}

func TestLoadParsesLimits(t *testing.T) {
	values := validEnvironment()
	values[EnvBackupRequestTimeout] = "3s"
	values[EnvRateLimitPerSecond] = "7"
	values[EnvAccessLogRetentionDays] = "30"
	values[EnvAllowPlaintextHTTP] = "true"
	values[EnvBackupEndpoint] = "http://object-store.internal:9000"
	cfg, err := Load(environment(values), noFiles)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.BackupRequestTimeout != 3*time.Second || cfg.RateLimitPerSecond != 7 || cfg.AccessLogRetentionDays != 30 || !cfg.AllowPlaintextHTTP {
		t.Fatalf("limits parsed wrong: %+v", cfg)
	}
}

func TestLoadAllowsPlaintextHTTPOnlyWhenExplicit(t *testing.T) {
	values := validEnvironment()
	delete(values, EnvTLSCertFile)
	delete(values, EnvTLSKeyFile)
	if _, err := Load(environment(values), noFiles); err == nil || !strings.Contains(err.Error(), EnvAllowPlaintextHTTP) {
		t.Fatalf("got %v, want a refusal that names %s", err, EnvAllowPlaintextHTTP)
	}
	values[EnvAllowPlaintextHTTP] = "true"
	cfg, err := Load(environment(values), noFiles)
	if err != nil || cfg.TLSEnabled() || !cfg.AllowPlaintextHTTP {
		t.Fatalf("explicit plaintext opt-in rejected: %v", err)
	}
}

func TestLoadAcceptsGoogleCloudStorageWithoutPrefix(t *testing.T) {
	values := validEnvironment()
	values[EnvBackupURL] = "gs://vault-backups"
	cfg, err := Load(environment(values), noFiles)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.Backup != (BackupLocation{Scheme: BackupSchemeGCS, Bucket: "vault-backups"}) {
		t.Fatalf("backup location parsed wrong: %+v", cfg.Backup)
	}
}

func TestSecretFileWarnings(t *testing.T) {
	directory := t.TempDir()
	open := filepath.Join(directory, "open")
	closed := filepath.Join(directory, "closed")
	_ = os.WriteFile(open, []byte("x"), 0o644)
	_ = os.WriteFile(closed, []byte("x"), 0o400)
	warnings := SecretFileWarnings(Config{MasterKeysFile: open, AccessTokensFile: closed})
	if len(warnings) != 1 || !strings.Contains(warnings[0], open) {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
}

func TestLoadRejectsInvalidValuesWithoutEchoingSecrets(t *testing.T) {
	shortMasterKey := base64.StdEncoding.EncodeToString([]byte("sixteen-byte-key"))
	cases := map[string]struct {
		values         map[string]string
		readFile       func(string) ([]byte, error)
		expectedReason string
		secret         string
	}{
		"missing master keys": {
			values:         map[string]string{EnvMasterKeys: ""},
			expectedReason: "VAULT_MASTER_KEYS or VAULT_MASTER_KEYS_FILE is required",
		},
		"master keys in env and file": {
			values:         map[string]string{EnvMasterKeysFile: "/run/secrets/master-keys"},
			expectedReason: "set only one of VAULT_MASTER_KEYS and VAULT_MASTER_KEYS_FILE",
		},
		"unreadable master keys file": {
			values:         map[string]string{EnvMasterKeys: "", EnvMasterKeysFile: "/missing"},
			expectedReason: `cannot read the file "/missing"`,
		},
		"master key without id": {
			values:         map[string]string{EnvMasterKeys: fakeCurrentMasterKey},
			expectedReason: "entry 1 is not in the form id:base64-key",
			secret:         fakeCurrentMasterKey,
		},
		"master key with wrong size": {
			values:         map[string]string{EnvMasterKeys: "current:" + shortMasterKey},
			expectedReason: "must decode to exactly 32 bytes, got 16 bytes",
			secret:         shortMasterKey,
		},
		"master key not base64": {
			values:         map[string]string{EnvMasterKeys: "current:not*base64*secret*value"},
			expectedReason: "is not valid base64",
			secret:         "not*base64*secret*value",
		},
		"repeated master key id": {
			values:         map[string]string{EnvMasterKeys: "same:" + fakeCurrentMasterKey + ",same:" + fakePreviousMasterKey},
			expectedReason: `repeats the id "same"`,
			secret:         fakePreviousMasterKey,
		},
		"missing access tokens": {
			values:         map[string]string{EnvAccessTokens: " "},
			expectedReason: "VAULT_ACCESS_TOKENS or VAULT_ACCESS_TOKENS_FILE is required",
		},
		"short access token": {
			values:         map[string]string{EnvAccessTokens: "app:short-secret-token"},
			expectedReason: "shorter than 32 characters",
			secret:         "short-secret-token",
		},
		"low entropy access token": {
			values:         map[string]string{EnvAccessTokens: "app:" + strings.Repeat("ab", 20)},
			expectedReason: "fewer than 10 distinct characters",
			secret:         strings.Repeat("ab", 20),
		},
		"access token without id": {
			values:         map[string]string{EnvAccessTokens: fakeAccessToken},
			expectedReason: "entry 1 is not in the form id:token",
			secret:         fakeAccessToken,
		},
		"reused access token": {
			values:         map[string]string{EnvAccessTokens: "a:" + fakeAccessToken + ",b:" + fakeAccessToken},
			expectedReason: "reuses the token of another entry",
			secret:         fakeAccessToken,
		},
		"scope for unknown token": {
			values:         map[string]string{EnvAccessTokenScopes: "typo=acme"},
			expectedReason: `names the access token id "typo", which is not configured`,
		},
		"scope with invalid tenant": {
			values:         map[string]string{EnvAccessTokenScopes: "app=acme|bad tenant"},
			expectedReason: "has an invalid tenant",
		},
		"scope without equals": {
			values:         map[string]string{EnvAccessTokenScopes: "app"},
			expectedReason: "is not in the form id=tenant1|tenant2",
		},
		"missing backup url": {
			values:         map[string]string{EnvBackupURL: ""},
			expectedReason: "VAULT_BACKUP_URL is required",
		},
		"unsupported backup scheme": {
			values:         map[string]string{EnvBackupURL: "azure://bucket"},
			expectedReason: "must start with s3:// or gs://",
		},
		"backup url with credentials": {
			values:         map[string]string{EnvBackupURL: "s3://user:secret-password@bucket/prefix"},
			expectedReason: "without query, fragment or credentials",
			secret:         "secret-password",
		},
		"plaintext backup endpoint": {
			values:         map[string]string{EnvBackupEndpoint: "http://object-store.internal:9000"},
			expectedReason: "VAULT_BACKUP_ENDPOINT uses http://",
		},
		"bucket owner on gcs": {
			values:         map[string]string{EnvBackupURL: "gs://bucket", EnvBackupExpectedBucketOwner: "123456789012"},
			expectedReason: "applies only to s3:// backups",
		},
		"bucket owner malformed": {
			values:         map[string]string{EnvBackupExpectedBucketOwner: "owner"},
			expectedReason: "must be a 12-digit AWS account id",
		},
		"only certificate file": {
			values:         map[string]string{EnvTLSKeyFile: ""},
			expectedReason: "must be set together",
		},
		"client ca without tls": {
			values:         map[string]string{EnvTLSCertFile: "", EnvTLSKeyFile: "", EnvAllowPlaintextHTTP: "true", EnvTLSClientCAFile: "/tls/ca.crt"},
			expectedReason: "VAULT_TLS_CLIENT_CA_FILE requires",
		},
		"plaintext flag not boolean": {
			values:         map[string]string{EnvAllowPlaintextHTTP: "maybe"},
			expectedReason: "VAULT_ALLOW_PLAINTEXT_HTTP must be true or false",
		},
		"timeout not duration": {
			values:         map[string]string{EnvBackupRequestTimeout: "ten"},
			expectedReason: "VAULT_BACKUP_REQUEST_TIMEOUT must be a duration",
		},
		"rate limit zero": {
			values:         map[string]string{EnvRateLimitPerSecond: "0"},
			expectedReason: "VAULT_RATE_LIMIT_PER_SECOND must be a whole number",
		},
		"retention negative": {
			values:         map[string]string{EnvAccessLogRetentionDays: "-1"},
			expectedReason: "VAULT_ACCESS_LOG_RETENTION_DAYS must be a whole number",
		},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			values := validEnvironment()
			for key, value := range testCase.values {
				values[key] = value
			}
			readFile := testCase.readFile
			if readFile == nil {
				readFile = noFiles
			}
			_, err := Load(environment(values), readFile)
			if err == nil {
				t.Fatal("Load accepted an invalid configuration")
			}
			if !strings.Contains(err.Error(), testCase.expectedReason) {
				t.Fatalf("error %q does not explain %q", err, testCase.expectedReason)
			}
			if testCase.secret != "" && strings.Contains(err.Error(), testCase.secret) {
				t.Fatal("error message echoes a secret value")
			}
			if strings.Contains(err.Error(), fakeAccessToken) || strings.Contains(err.Error(), fakeCurrentMasterKey) {
				t.Fatal("error message echoes a configured secret")
			}
		})
	}
}
