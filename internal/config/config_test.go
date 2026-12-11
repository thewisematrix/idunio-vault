package config

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

const (
	fakeCurrentMasterKey  = "Y3VycmVudC1tYXN0ZXIta2V5LTMyLWJ5dGVzLWxvbmc="
	fakePreviousMasterKey = "cHJldmlvdXMtbWFzdGVyLWtleS0zMi1ieXRlLWxvbmc="
	fakeAccessToken       = "fake-access-token-for-tests-0123456789"
)

func environment(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func validEnvironment() map[string]string {
	return map[string]string{
		EnvMasterKeys:   "current:" + fakeCurrentMasterKey + ",previous:" + fakePreviousMasterKey,
		EnvAccessTokens: "idunio:" + fakeAccessToken,
		EnvBackupURL:    "s3://vault-backups/production/",
	}
}

func TestLoadAppliesDefaultsAndParsesEntries(t *testing.T) {
	cfg, err := Load(environment(validEnvironment()))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.ListenAddr != DefaultListenAddr || cfg.DataDir != DefaultDataDir {
		t.Fatalf("defaults not applied: listen %q data dir %q", cfg.ListenAddr, cfg.DataDir)
	}
	if len(cfg.MasterKeys) != 2 || cfg.MasterKeys[0].ID != "current" || cfg.MasterKeys[1].ID != "previous" {
		t.Fatalf("master keys parsed in wrong order: %+v", cfg.MasterKeys)
	}
	expected, _ := base64.StdEncoding.DecodeString(fakeCurrentMasterKey)
	if !bytes.Equal(cfg.MasterKeys[0].Material, expected) {
		t.Fatal("current master key material was not decoded")
	}
	if len(cfg.AccessTokens) != 1 || cfg.AccessTokens[0].ID != "idunio" || cfg.AccessTokens[0].Token != fakeAccessToken {
		t.Fatalf("access tokens parsed wrong")
	}
	if cfg.Backup != (BackupLocation{Scheme: BackupSchemeS3, Bucket: "vault-backups", Prefix: "production"}) {
		t.Fatalf("backup location parsed wrong: %+v", cfg.Backup)
	}
	if cfg.TLSEnabled() {
		t.Fatal("TLS must be disabled without certificate files")
	}
}

func TestLoadAcceptsGoogleCloudStorageWithoutPrefix(t *testing.T) {
	values := validEnvironment()
	values[EnvBackupURL] = "gs://vault-backups"
	cfg, err := Load(environment(values))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.Backup != (BackupLocation{Scheme: BackupSchemeGCS, Bucket: "vault-backups"}) {
		t.Fatalf("backup location parsed wrong: %+v", cfg.Backup)
	}
}

func TestLoadRejectsInvalidValuesWithoutEchoingSecrets(t *testing.T) {
	shortMasterKey := base64.StdEncoding.EncodeToString([]byte("sixteen-byte-key"))
	cases := map[string]struct {
		values         map[string]string
		expectedReason string
		secret         string
	}{
		"missing master keys": {
			values:         map[string]string{EnvMasterKeys: ""},
			expectedReason: "VAULT_MASTER_KEYS is required",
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
			expectedReason: "VAULT_ACCESS_TOKENS is required",
		},
		"short access token": {
			values:         map[string]string{EnvAccessTokens: "idunio:short-secret-token"},
			expectedReason: "shorter than 32 characters",
			secret:         "short-secret-token",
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
		"only certificate file": {
			values:         map[string]string{EnvTLSCertFile: "/tls/cert.pem"},
			expectedReason: "must be set together",
		},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			values := validEnvironment()
			for key, value := range testCase.values {
				values[key] = value
			}
			_, err := Load(environment(values))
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
