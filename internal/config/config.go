package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/keywrap"
)

const (
	EnvMasterKeys                = "VAULT_MASTER_KEYS"
	EnvMasterKeysFile            = "VAULT_MASTER_KEYS_FILE"
	EnvAccessTokens              = "VAULT_ACCESS_TOKENS"
	EnvAccessTokensFile          = "VAULT_ACCESS_TOKENS_FILE"
	EnvAccessTokenScopes         = "VAULT_ACCESS_TOKEN_SCOPES"
	EnvListenAddr                = "VAULT_LISTEN_ADDR"
	EnvTLSCertFile               = "VAULT_TLS_CERT_FILE"
	EnvTLSKeyFile                = "VAULT_TLS_KEY_FILE"
	EnvTLSClientCAFile           = "VAULT_TLS_CLIENT_CA_FILE"
	EnvAllowPlaintextHTTP        = "VAULT_ALLOW_PLAINTEXT_HTTP"
	EnvDataDir                   = "VAULT_DATA_DIR"
	EnvBackupURL                 = "VAULT_BACKUP_URL"
	EnvBackupEndpoint            = "VAULT_BACKUP_ENDPOINT"
	EnvBackupRegion              = "VAULT_BACKUP_REGION"
	EnvBackupExpectedBucketOwner = "VAULT_BACKUP_EXPECTED_BUCKET_OWNER"
	EnvBackupRequestTimeout      = "VAULT_BACKUP_REQUEST_TIMEOUT"
	EnvRateLimitPerSecond        = "VAULT_RATE_LIMIT_PER_SECOND"
	EnvAccessLogRetentionDays    = "VAULT_ACCESS_LOG_RETENTION_DAYS"

	DefaultListenAddr             = ":8080"
	DefaultDataDir                = "/data"
	DefaultBackupRequestTimeout   = 10 * time.Second
	MaxBackupRequestTimeout       = 5 * time.Minute
	DefaultRateLimitPerSecond     = 50
	MaxRateLimitPerSecond         = 100000
	DefaultAccessLogRetentionDays = 400
	MaxAccessLogRetentionDays     = 36500

	MinAccessTokenLength             = 32
	MinAccessTokenDistinctCharacters = 10

	BackupSchemeS3  = "s3"
	BackupSchemeGCS = "gs"

	allTenantsWildcard = "*"
	readOnlySuffix     = ":read"
)

var (
	identifierPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	tenantPattern      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	bucketOwnerPattern = regexp.MustCompile(`^[0-9]{12}$`)
)

type AccessToken struct {
	ID    string
	Token string
}

type AccessTokenScope struct {
	AllTenants bool
	Tenants    []string
	ReadOnly   bool
}

func (s AccessTokenScope) AllowsTenant(tenant string) bool {
	if s.AllTenants {
		return true
	}
	for _, allowed := range s.Tenants {
		if allowed == tenant {
			return true
		}
	}
	return false
}

type BackupLocation struct {
	Scheme string
	Bucket string
	Prefix string
}

type Config struct {
	MasterKeys                []keywrap.MasterKey
	AccessTokens              []AccessToken
	AccessTokensFile          string
	MasterKeysFile            string
	AccessTokenScopes         map[string]AccessTokenScope
	ListenAddr                string
	TLSCertFile               string
	TLSKeyFile                string
	TLSClientCAFile           string
	AllowPlaintextHTTP        bool
	DataDir                   string
	Backup                    BackupLocation
	BackupEndpoint            string
	BackupRegion              string
	BackupExpectedBucketOwner string
	BackupRequestTimeout      time.Duration
	RateLimitPerSecond        int
	AccessLogRetentionDays    int
}

func (c Config) TLSEnabled() bool {
	return c.TLSCertFile != "" && c.TLSKeyFile != ""
}

func (c Config) ScopeOf(accessTokenID string) AccessTokenScope {
	if scope, found := c.AccessTokenScopes[accessTokenID]; found {
		return scope
	}
	return AccessTokenScope{AllTenants: true}
}

func Load(getenv func(string) string, readFile func(string) ([]byte, error)) (Config, error) {
	var problems []error
	cfg := Config{
		ListenAddr:                valueOrDefault(getenv(EnvListenAddr), DefaultListenAddr),
		TLSCertFile:               strings.TrimSpace(getenv(EnvTLSCertFile)),
		TLSKeyFile:                strings.TrimSpace(getenv(EnvTLSKeyFile)),
		TLSClientCAFile:           strings.TrimSpace(getenv(EnvTLSClientCAFile)),
		DataDir:                   valueOrDefault(getenv(EnvDataDir), DefaultDataDir),
		BackupEndpoint:            strings.TrimSpace(getenv(EnvBackupEndpoint)),
		BackupRegion:              strings.TrimSpace(getenv(EnvBackupRegion)),
		BackupExpectedBucketOwner: strings.TrimSpace(getenv(EnvBackupExpectedBucketOwner)),
		MasterKeysFile:            strings.TrimSpace(getenv(EnvMasterKeysFile)),
		AccessTokensFile:          strings.TrimSpace(getenv(EnvAccessTokensFile)),
	}

	rawMasterKeys, err := secretValue(getenv, readFile, EnvMasterKeys, EnvMasterKeysFile)
	if err != nil {
		problems = append(problems, err)
	} else if cfg.MasterKeys, err = parseMasterKeys(rawMasterKeys); err != nil {
		problems = append(problems, err)
	}

	rawAccessTokens, err := secretValue(getenv, readFile, EnvAccessTokens, EnvAccessTokensFile)
	if err != nil {
		problems = append(problems, err)
	} else if cfg.AccessTokens, err = ParseAccessTokens(rawAccessTokens); err != nil {
		problems = append(problems, err)
	}

	if cfg.AccessTokenScopes, err = parseAccessTokenScopes(getenv(EnvAccessTokenScopes), cfg.AccessTokens); err != nil {
		problems = append(problems, err)
	}

	if cfg.AllowPlaintextHTTP, err = parseBool(getenv(EnvAllowPlaintextHTTP), EnvAllowPlaintextHTTP); err != nil {
		problems = append(problems, err)
	}
	if (cfg.TLSCertFile == "") != (cfg.TLSKeyFile == "") {
		problems = append(problems, fmt.Errorf("%s and %s must be set together", EnvTLSCertFile, EnvTLSKeyFile))
	} else if !cfg.TLSEnabled() && !cfg.AllowPlaintextHTTP {
		problems = append(problems, fmt.Errorf("%s and %s are required to serve HTTPS; set %s=true only when a proxy or service mesh in front of the vault terminates TLS", EnvTLSCertFile, EnvTLSKeyFile, EnvAllowPlaintextHTTP))
	}
	if cfg.TLSClientCAFile != "" && !cfg.TLSEnabled() {
		problems = append(problems, fmt.Errorf("%s requires %s and %s", EnvTLSClientCAFile, EnvTLSCertFile, EnvTLSKeyFile))
	}

	if cfg.Backup, err = parseBackupURL(getenv(EnvBackupURL)); err != nil {
		problems = append(problems, err)
	}
	if strings.HasPrefix(strings.ToLower(cfg.BackupEndpoint), "http://") && !cfg.AllowPlaintextHTTP {
		problems = append(problems, fmt.Errorf("%s uses http://; use https:// or set %s=true", EnvBackupEndpoint, EnvAllowPlaintextHTTP))
	}
	if cfg.BackupExpectedBucketOwner != "" {
		if cfg.Backup.Scheme != BackupSchemeS3 {
			problems = append(problems, fmt.Errorf("%s applies only to s3:// backups", EnvBackupExpectedBucketOwner))
		} else if !bucketOwnerPattern.MatchString(cfg.BackupExpectedBucketOwner) {
			problems = append(problems, fmt.Errorf("%s must be a 12-digit AWS account id", EnvBackupExpectedBucketOwner))
		}
	}

	if cfg.BackupRequestTimeout, err = parseDuration(getenv(EnvBackupRequestTimeout), EnvBackupRequestTimeout, DefaultBackupRequestTimeout, MaxBackupRequestTimeout); err != nil {
		problems = append(problems, err)
	}
	if cfg.RateLimitPerSecond, err = parsePositiveInteger(getenv(EnvRateLimitPerSecond), EnvRateLimitPerSecond, DefaultRateLimitPerSecond, MaxRateLimitPerSecond); err != nil {
		problems = append(problems, err)
	}
	if cfg.AccessLogRetentionDays, err = parsePositiveInteger(getenv(EnvAccessLogRetentionDays), EnvAccessLogRetentionDays, DefaultAccessLogRetentionDays, MaxAccessLogRetentionDays); err != nil {
		problems = append(problems, err)
	}

	if len(problems) > 0 {
		return Config{}, fmt.Errorf("invalid configuration: %w", errors.Join(problems...))
	}
	return cfg, nil
}

func SecretFileWarnings(cfg Config) []string {
	var warnings []string
	for _, path := range []string{cfg.MasterKeysFile, cfg.AccessTokensFile, cfg.TLSKeyFile} {
		if path == "" {
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if info.Mode().Perm()&0o077 != 0 {
			warnings = append(warnings, fmt.Sprintf("secret file %q is readable by group or others (mode %o); restrict it to 0400", path, info.Mode().Perm()))
		}
	}
	return warnings
}

func secretValue(getenv func(string) string, readFile func(string) ([]byte, error), valueVariable, fileVariable string) (string, error) {
	value := getenv(valueVariable)
	path := strings.TrimSpace(getenv(fileVariable))
	switch {
	case strings.TrimSpace(value) != "" && path != "":
		return "", fmt.Errorf("set only one of %s and %s", valueVariable, fileVariable)
	case path != "":
		content, err := readFile(path)
		if err != nil {
			return "", fmt.Errorf("%s: cannot read the file %q", fileVariable, path)
		}
		return strings.TrimSpace(string(content)), nil
	default:
		return value, nil
	}
}

func ReadAccessTokensFile(path string, readFile func(string) ([]byte, error)) ([]AccessToken, error) {
	content, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: cannot read the file %q", EnvAccessTokensFile, path)
	}
	return ParseAccessTokens(strings.TrimSpace(string(content)))
}

func valueOrDefault(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

func parseBool(raw, variable string) (bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s must be true or false", variable)
	}
	return value, nil
}

func parseDuration(raw, variable string, fallback, maximum time.Duration) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value <= 0 || value > maximum {
		return 0, fmt.Errorf("%s must be a duration such as 10s, greater than zero and at most %s", variable, maximum)
	}
	return value, nil
}

func parsePositiveInteger(raw, variable string, fallback, maximum int) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > maximum {
		return 0, fmt.Errorf("%s must be a whole number from 1 to %d", variable, maximum)
	}
	return value, nil
}

func parseMasterKeys(raw string) ([]keywrap.MasterKey, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("%s or %s is required: a comma-separated list of id:base64-key entries, each key %d bytes, the first being the current master key", EnvMasterKeys, EnvMasterKeysFile, keywrap.MasterKeySize)
	}
	var problems []error
	var masterKeys []keywrap.MasterKey
	seen := map[string]bool{}
	for index, entry := range strings.Split(raw, ",") {
		position := index + 1
		id, encodedKey, found := strings.Cut(strings.TrimSpace(entry), ":")
		if !found {
			problems = append(problems, fmt.Errorf("master key entry %d is not in the form id:base64-key", position))
			continue
		}
		if !identifierPattern.MatchString(id) {
			problems = append(problems, fmt.Errorf("master key entry %d has an invalid id: use 1 to 64 characters from A-Z a-z 0-9 . _ -", position))
			continue
		}
		if seen[id] {
			problems = append(problems, fmt.Errorf("master key entry %d repeats the id %q", position, id))
			continue
		}
		seen[id] = true
		material, err := decodeBase64(encodedKey)
		if err != nil {
			problems = append(problems, fmt.Errorf("master key entry %d (id %q) is not valid base64", position, id))
			continue
		}
		if len(material) != keywrap.MasterKeySize {
			problems = append(problems, fmt.Errorf("master key entry %d (id %q) must decode to exactly %d bytes, got %d bytes", position, id, keywrap.MasterKeySize, len(material)))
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

func ParseAccessTokens(raw string) ([]AccessToken, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("%s or %s is required: a comma-separated list of id:token entries, each token at least %d characters", EnvAccessTokens, EnvAccessTokensFile, MinAccessTokenLength)
	}
	var problems []error
	var accessTokens []AccessToken
	seenIDs := map[string]bool{}
	seenTokens := map[string]bool{}
	for index, entry := range strings.Split(raw, ",") {
		position := index + 1
		id, token, found := strings.Cut(strings.TrimSpace(entry), ":")
		if !found {
			problems = append(problems, fmt.Errorf("access token entry %d is not in the form id:token", position))
			continue
		}
		if !identifierPattern.MatchString(id) {
			problems = append(problems, fmt.Errorf("access token entry %d has an invalid id: use 1 to 64 characters from A-Z a-z 0-9 . _ -", position))
			continue
		}
		if seenIDs[id] {
			problems = append(problems, fmt.Errorf("access token entry %d repeats the id %q", position, id))
			continue
		}
		seenIDs[id] = true
		if len(token) < MinAccessTokenLength {
			problems = append(problems, fmt.Errorf("access token entry %d (id %q) has a token shorter than %d characters", position, id, MinAccessTokenLength))
			continue
		}
		if strings.ContainsAny(token, " \t\r\n") {
			problems = append(problems, fmt.Errorf("access token entry %d (id %q) has a token with whitespace", position, id))
			continue
		}
		if distinctCharacters(token) < MinAccessTokenDistinctCharacters {
			problems = append(problems, fmt.Errorf("access token entry %d (id %q) has a token with fewer than %d distinct characters; generate it with a random source such as \"openssl rand -hex 32\"", position, id, MinAccessTokenDistinctCharacters))
			continue
		}
		if seenTokens[token] {
			problems = append(problems, fmt.Errorf("access token entry %d (id %q) reuses the token of another entry", position, id))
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

func distinctCharacters(value string) int {
	seen := map[rune]bool{}
	for _, character := range value {
		seen[character] = true
	}
	return len(seen)
}

func parseAccessTokenScopes(raw string, accessTokens []AccessToken) (map[string]AccessTokenScope, error) {
	scopes := map[string]AccessTokenScope{}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return scopes, nil
	}
	knownIDs := map[string]bool{}
	for _, accessToken := range accessTokens {
		knownIDs[accessToken.ID] = true
	}
	var problems []error
	for index, entry := range strings.Split(raw, ";") {
		position := index + 1
		entry = strings.TrimSpace(entry)
		id, tenants, found := strings.Cut(entry, "=")
		if !found {
			problems = append(problems, fmt.Errorf("%s entry %d is not in the form id=tenant1|tenant2 or id=* (optionally ending with :read)", EnvAccessTokenScopes, position))
			continue
		}
		id = strings.TrimSpace(id)
		if !identifierPattern.MatchString(id) {
			problems = append(problems, fmt.Errorf("%s entry %d has an invalid access token id", EnvAccessTokenScopes, position))
			continue
		}
		if len(accessTokens) > 0 && !knownIDs[id] {
			problems = append(problems, fmt.Errorf("%s entry %d names the access token id %q, which is not configured", EnvAccessTokenScopes, position, id))
			continue
		}
		if _, repeated := scopes[id]; repeated {
			problems = append(problems, fmt.Errorf("%s entry %d repeats the access token id %q", EnvAccessTokenScopes, position, id))
			continue
		}
		scope := AccessTokenScope{}
		tenants = strings.TrimSpace(tenants)
		if strings.HasSuffix(tenants, readOnlySuffix) {
			scope.ReadOnly = true
			tenants = strings.TrimSuffix(tenants, readOnlySuffix)
		}
		if tenants == allTenantsWildcard {
			scope.AllTenants = true
			scopes[id] = scope
			continue
		}
		valid := true
		for _, tenant := range strings.Split(tenants, "|") {
			tenant = strings.TrimSpace(tenant)
			if !tenantPattern.MatchString(tenant) {
				problems = append(problems, fmt.Errorf("%s entry %d (id %q) has an invalid tenant: use * or 1 to 128 characters from A-Z a-z 0-9 . _ - separated by |", EnvAccessTokenScopes, position, id))
				valid = false
				break
			}
			scope.Tenants = append(scope.Tenants, tenant)
		}
		if valid {
			scopes[id] = scope
		}
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	return scopes, nil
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
