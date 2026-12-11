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

	"github.com/thewisematrix/idunio-vault/internal/clientauth"
)

const (
	fakeCurrentMasterKey  = "Y3VycmVudC1tYXN0ZXIta2V5LTMyLWJ5dGVzLWxvbmc="
	fakePreviousMasterKey = "cHJldmlvdXMtbWFzdGVyLWtleS0zMi1ieXRlLWxvbmc="
)

var (
	appPublicKeyLine       = generatePublicKeyLine()
	reportingPublicKeyLine = generatePublicKeyLine()
)

func generatePublicKeyLine() string {
	_, publicLine, err := clientauth.GenerateClientKeys()
	if err != nil {
		panic(err)
	}
	return publicLine
}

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
		EnvMasterKeys:       "current:" + fakeCurrentMasterKey + ",previous:" + fakePreviousMasterKey,
		EnvClientPublicKeys: "app=" + appPublicKeyLine + "@*:write; reporting=" + reportingPublicKeyLine + "@acme|globex",
		EnvBackupURL:        "s3://vault-backups/production/",
		EnvTLSCertFile:      "/tls/tls.crt",
		EnvTLSKeyFile:       "/tls/tls.key",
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
	if cfg.BackupRequestTimeout != DefaultBackupRequestTimeout || cfg.RateLimitPerSecond != DefaultRateLimitPerSecond || cfg.AccessLogRetentionDays != DefaultAccessLogRetentionDays || cfg.AccessLogAnchorInterval != 5*time.Minute {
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
	if len(cfg.ClientKeys) != 2 || cfg.ClientKeys[0].ID != "app" || clientauth.FormatPublicKeyLine(cfg.ClientKeys[0].SigningKey, cfg.ClientKeys[0].SealingKey) != appPublicKeyLine {
		t.Fatalf("client public keys parsed wrong")
	}
	if cfg.Backup != (BackupLocation{Scheme: BackupSchemeS3, Bucket: "vault-backups", Prefix: "production"}) {
		t.Fatalf("backup location parsed wrong: %+v", cfg.Backup)
	}
	if scope := cfg.ClientKeys[0].Scope; !scope.AllTenants || !scope.CanWrite() {
		t.Fatalf("app scope parsed wrong: %+v", scope)
	}
	reporting := cfg.ClientKeys[1].Scope
	if reporting.AllTenants || reporting.Level != clientauth.AccessLevelRead || !reporting.AllowsTenant("acme") || !reporting.AllowsTenant("globex") || reporting.AllowsTenant("initech") {
		t.Fatalf("reporting scope parsed wrong: %+v", reporting)
	}
}

func TestClientKeyScopesAreReadOnlyUnlessMarkedProvisionOrWrite(t *testing.T) {
	cases := map[string]struct {
		scope      string
		allTenants bool
		level      clientauth.AccessLevel
	}{
		"no suffix is read-only":               {"*", true, clientauth.AccessLevelRead},
		"explicit read is read-only":           {"acme:read", false, clientauth.AccessLevelRead},
		"provision suffix allows provisioning": {"acme:provision", false, clientauth.AccessLevelProvision},
		"wildcard with provision":              {"*:provision", true, clientauth.AccessLevelProvision},
		"write suffix allows creation":         {"acme|globex:write", false, clientauth.AccessLevelWrite},
		"wildcard with write":                  {"*:write", true, clientauth.AccessLevelWrite},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			clientKeys, err := ParseClientPublicKeys("app=" + appPublicKeyLine + "@" + testCase.scope)
			if err != nil {
				t.Fatalf("ParseClientPublicKeys: %v", err)
			}
			scope := clientKeys[0].Scope
			if scope.AllTenants != testCase.allTenants || scope.Level != testCase.level {
				t.Fatalf("scope %q parsed as %+v", testCase.scope, scope)
			}
		})
	}
	for _, invalid := range []string{"acme:admin", "acme:write:read", "*:Write", "*:provision:write", "*:Provision"} {
		if _, err := ParseClientPublicKeys("app=" + appPublicKeyLine + "@" + invalid); err == nil {
			t.Fatalf("accepted the scope %q", invalid)
		}
	}
}

func TestLoadReadsSecretsFromFiles(t *testing.T) {
	values := validEnvironment()
	delete(values, EnvMasterKeys)
	delete(values, EnvClientPublicKeys)
	values[EnvMasterKeysFile] = "/run/secrets/master-keys"
	values[EnvClientPublicKeysFile] = "/etc/vault/client-public-keys"
	cfg, err := Load(environment(values), files(map[string]string{
		"/run/secrets/master-keys":      "\n  current:" + fakeCurrentMasterKey + "\r\n\n",
		"/etc/vault/client-public-keys": " \tapp=" + appPublicKeyLine + "@acme\n\n",
	}))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if len(cfg.MasterKeys) != 1 || len(cfg.ClientKeys) != 1 || cfg.ClientPublicKeysFile != "/etc/vault/client-public-keys" {
		t.Fatalf("secrets not read from files: %+v", cfg)
	}
}

func TestLoadParsesLimits(t *testing.T) {
	values := validEnvironment()
	values[EnvBackupRequestTimeout] = "3s"
	values[EnvRateLimitPerSecond] = "7"
	values[EnvAccessLogRetentionDays] = "30"
	values[EnvAccessLogAnchorInterval] = "90s"
	values[EnvAllowPlaintextHTTP] = "true"
	values[EnvBackupEndpoint] = "http://object-store.internal:9000"
	cfg, err := Load(environment(values), noFiles)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.BackupRequestTimeout != 3*time.Second || cfg.RateLimitPerSecond != 7 || cfg.AccessLogRetentionDays != 30 || cfg.AccessLogAnchorInterval != 90*time.Second || !cfg.AllowPlaintextHTTP {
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
	warnings := SecretFileWarnings(Config{MasterKeysFile: open, TLSKeyFile: closed})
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
		"missing client public keys": {
			values:         map[string]string{EnvClientPublicKeys: " "},
			expectedReason: "VAULT_CLIENT_PUBLIC_KEYS or VAULT_CLIENT_PUBLIC_KEYS_FILE is required",
		},
		"client keys in env and file": {
			values:         map[string]string{EnvClientPublicKeysFile: "/etc/vault/client-public-keys"},
			expectedReason: "set only one of VAULT_CLIENT_PUBLIC_KEYS and VAULT_CLIENT_PUBLIC_KEYS_FILE",
		},
		"client key without scope": {
			values:         map[string]string{EnvClientPublicKeys: "app=" + appPublicKeyLine},
			expectedReason: "is not in the form id=<public key line>@<tenant1|tenant2 or *>[:read|:provision|:write]",
		},
		"client key with malformed line": {
			values:         map[string]string{EnvClientPublicKeys: "app=ed25519:abc.x25519:def@*"},
			expectedReason: "public key line must be",
		},
		"client key with invalid tenant": {
			values:         map[string]string{EnvClientPublicKeys: "app=" + appPublicKeyLine + "@acme|bad tenant"},
			expectedReason: "tenants must be *",
		},
		"repeated client key id": {
			values:         map[string]string{EnvClientPublicKeys: "app=" + appPublicKeyLine + "@*;app=" + reportingPublicKeyLine + "@*"},
			expectedReason: `repeats the id "app"`,
		},
		"reused client public key": {
			values:         map[string]string{EnvClientPublicKeys: "app=" + appPublicKeyLine + "@*;copy=" + appPublicKeyLine + "@*"},
			expectedReason: "reuses the public key of another entry",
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
		"anchor interval too short": {
			values:         map[string]string{EnvAccessLogAnchorInterval: "1s"},
			expectedReason: "VAULT_ACCESS_LOG_ANCHOR_INTERVAL must be at least 10s",
		},
		"anchor interval too long": {
			values:         map[string]string{EnvAccessLogAnchorInterval: "48h"},
			expectedReason: "VAULT_ACCESS_LOG_ANCHOR_INTERVAL must be a duration",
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
			if strings.Contains(err.Error(), fakeCurrentMasterKey) {
				t.Fatal("error message echoes a configured secret")
			}
		})
	}
}
