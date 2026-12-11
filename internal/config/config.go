package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/thewisematrix/idunio-vault/internal/keywrap"
)

const (
	EnvMasterKeys     = "VAULT_MASTER_KEYS"
	EnvAccessTokens   = "VAULT_ACCESS_TOKENS"
	EnvListenAddr     = "VAULT_LISTEN_ADDR"
	EnvTLSCertFile    = "VAULT_TLS_CERT_FILE"
	EnvTLSKeyFile     = "VAULT_TLS_KEY_FILE"
	EnvDataDir        = "VAULT_DATA_DIR"
	EnvBackupURL      = "VAULT_BACKUP_URL"
	EnvBackupEndpoint = "VAULT_BACKUP_ENDPOINT"
	EnvBackupRegion   = "VAULT_BACKUP_REGION"

	DefaultListenAddr = ":8080"
	DefaultDataDir    = "/data"

	MinAccessTokenLength = 32

	BackupSchemeS3  = "s3"
	BackupSchemeGCS = "gs"
)

var identifierPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type AccessToken struct {
	ID    string
	Token string
}

type BackupLocation struct {
	Scheme string
	Bucket string
	Prefix string
}

type Config struct {
	MasterKeys     []keywrap.MasterKey
	AccessTokens   []AccessToken
	ListenAddr     string
	TLSCertFile    string
	TLSKeyFile     string
	DataDir        string
	Backup         BackupLocation
	BackupEndpoint string
	BackupRegion   string
}

func (c Config) TLSEnabled() bool {
	return c.TLSCertFile != "" && c.TLSKeyFile != ""
}

func Load(getenv func(string) string) (Config, error) {
	var problems []error
	cfg := Config{
		ListenAddr:     valueOrDefault(getenv(EnvListenAddr), DefaultListenAddr),
		TLSCertFile:    strings.TrimSpace(getenv(EnvTLSCertFile)),
		TLSKeyFile:     strings.TrimSpace(getenv(EnvTLSKeyFile)),
		DataDir:        valueOrDefault(getenv(EnvDataDir), DefaultDataDir),
		BackupEndpoint: strings.TrimSpace(getenv(EnvBackupEndpoint)),
		BackupRegion:   strings.TrimSpace(getenv(EnvBackupRegion)),
	}

	masterKeys, err := parseMasterKeys(getenv(EnvMasterKeys))
	if err != nil {
		problems = append(problems, err)
	}
	cfg.MasterKeys = masterKeys

	accessTokens, err := parseAccessTokens(getenv(EnvAccessTokens))
	if err != nil {
		problems = append(problems, err)
	}
	cfg.AccessTokens = accessTokens

	if (cfg.TLSCertFile == "") != (cfg.TLSKeyFile == "") {
		problems = append(problems, fmt.Errorf("%s and %s must be set together to serve HTTPS, or both left empty to serve plain HTTP", EnvTLSCertFile, EnvTLSKeyFile))
	}

	backup, err := parseBackupURL(getenv(EnvBackupURL))
	if err != nil {
		problems = append(problems, err)
	}
	cfg.Backup = backup

	if len(problems) > 0 {
		return Config{}, fmt.Errorf("invalid configuration: %w", errors.Join(problems...))
	}
	return cfg, nil
}

func valueOrDefault(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

func parseMasterKeys(raw string) ([]keywrap.MasterKey, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("%s is required: a comma-separated list of id:base64-key entries, each key %d bytes, the first being the current master key", EnvMasterKeys, keywrap.MasterKeySize)
	}
	var problems []error
	var masterKeys []keywrap.MasterKey
	seen := map[string]bool{}
	for index, entry := range strings.Split(raw, ",") {
		position := index + 1
		id, encodedKey, found := strings.Cut(strings.TrimSpace(entry), ":")
		if !found {
			problems = append(problems, fmt.Errorf("%s entry %d is not in the form id:base64-key", EnvMasterKeys, position))
			continue
		}
		if !identifierPattern.MatchString(id) {
			problems = append(problems, fmt.Errorf("%s entry %d has an invalid id: use 1 to 64 characters from A-Z a-z 0-9 . _ -", EnvMasterKeys, position))
			continue
		}
		if seen[id] {
			problems = append(problems, fmt.Errorf("%s entry %d repeats the id %q", EnvMasterKeys, position, id))
			continue
		}
		seen[id] = true
		material, err := decodeBase64(encodedKey)
		if err != nil {
			problems = append(problems, fmt.Errorf("%s entry %d (id %q) is not valid base64", EnvMasterKeys, position, id))
			continue
		}
		if len(material) != keywrap.MasterKeySize {
			problems = append(problems, fmt.Errorf("%s entry %d (id %q) must decode to exactly %d bytes, got %d bytes", EnvMasterKeys, position, id, keywrap.MasterKeySize, len(material)))
			continue
		}
		masterKeys = append(masterKeys, keywrap.MasterKey{ID: id, Material: material})
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	return masterKeys, nil
}

func decodeBase64(encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := encoding.DecodeString(encoded); err == nil {
			return decoded, nil
		}
	}
	return nil, errors.New("invalid base64")
}

func parseAccessTokens(raw string) ([]AccessToken, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("%s is required: a comma-separated list of id:token entries, each token at least %d characters", EnvAccessTokens, MinAccessTokenLength)
	}
	var problems []error
	var accessTokens []AccessToken
	seenIDs := map[string]bool{}
	seenTokens := map[string]bool{}
	for index, entry := range strings.Split(raw, ",") {
		position := index + 1
		id, token, found := strings.Cut(strings.TrimSpace(entry), ":")
		if !found {
			problems = append(problems, fmt.Errorf("%s entry %d is not in the form id:token", EnvAccessTokens, position))
			continue
		}
		if !identifierPattern.MatchString(id) {
			problems = append(problems, fmt.Errorf("%s entry %d has an invalid id: use 1 to 64 characters from A-Z a-z 0-9 . _ -", EnvAccessTokens, position))
			continue
		}
		if seenIDs[id] {
			problems = append(problems, fmt.Errorf("%s entry %d repeats the id %q", EnvAccessTokens, position, id))
			continue
		}
		seenIDs[id] = true
		if len(token) < MinAccessTokenLength {
			problems = append(problems, fmt.Errorf("%s entry %d (id %q) has a token shorter than %d characters", EnvAccessTokens, position, id, MinAccessTokenLength))
			continue
		}
		if strings.ContainsAny(token, " \t\r\n") {
			problems = append(problems, fmt.Errorf("%s entry %d (id %q) has a token with whitespace", EnvAccessTokens, position, id))
			continue
		}
		if seenTokens[token] {
			problems = append(problems, fmt.Errorf("%s entry %d (id %q) reuses the token of another entry", EnvAccessTokens, position, id))
			continue
		}
		seenTokens[token] = true
		accessTokens = append(accessTokens, AccessToken{ID: id, Token: token})
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	return accessTokens, nil
}

func parseBackupURL(raw string) (BackupLocation, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return BackupLocation{}, fmt.Errorf("%s is required: s3://bucket/prefix or gs://bucket/prefix", EnvBackupURL)
	}
	scheme, rest, found := strings.Cut(raw, "://")
	if !found || (scheme != BackupSchemeS3 && scheme != BackupSchemeGCS) {
		return BackupLocation{}, fmt.Errorf("%s must start with s3:// or gs://", EnvBackupURL)
	}
	if strings.ContainsAny(rest, "?#@") {
		return BackupLocation{}, fmt.Errorf("%s must be only scheme, bucket and prefix, without query, fragment or credentials", EnvBackupURL)
	}
	bucket, prefix, _ := strings.Cut(rest, "/")
	if bucket == "" {
		return BackupLocation{}, fmt.Errorf("%s has no bucket name", EnvBackupURL)
	}
	return BackupLocation{Scheme: scheme, Bucket: bucket, Prefix: strings.Trim(prefix, "/")}, nil
}
