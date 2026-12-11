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

	"github.com/thewisematrix/idunio-vault/internal/clientauth"
	"github.com/thewisematrix/idunio-vault/internal/keywrap"
)

const (
	EnvMasterKeys                = "VAULT_MASTER_KEYS"
	EnvMasterKeysFile            = "VAULT_MASTER_KEYS_FILE"
	EnvClientPublicKeys          = "VAULT_CLIENT_PUBLIC_KEYS"
	EnvClientPublicKeysFile      = "VAULT_CLIENT_PUBLIC_KEYS_FILE"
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
	EnvAccessLogAnchorInterval   = "VAULT_ACCESS_LOG_ANCHOR_INTERVAL"

	DefaultListenAddr             = ":8080"
	DefaultDataDir                = "/data"
	DefaultBackupRequestTimeout   = 10 * time.Second
	MaxBackupRequestTimeout       = 5 * time.Minute
	DefaultRateLimitPerSecond     = 50
	MaxRateLimitPerSecond         = 100000
	DefaultAccessLogRetentionDays = 400
	MaxAccessLogRetentionDays     = 36500

	DefaultAccessLogAnchorInterval = 5 * time.Minute
	MinAccessLogAnchorInterval     = 10 * time.Second
	MaxAccessLogAnchorInterval     = 24 * time.Hour

	BackupSchemeS3  = "s3"
	BackupSchemeGCS = "gs"

	allTenantsWildcard   = "*"
	readScopeSuffix      = ":read"
	provisionScopeSuffix = ":provision"
	writeScopeSuffix     = ":write"
	tenantSeparator      = "|"
	clientKeyEntryForm   = "id=<public key line>@<tenant1|tenant2 or *>[:read|:provision|:write]"
)

var (
	identifierPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	tenantPattern      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	bucketOwnerPattern = regexp.MustCompile(`^[0-9]{12}$`)
)

type BackupLocation struct {
	Scheme string
	Bucket string
	Prefix string
}

type Config struct {
	MasterKeys                []keywrap.MasterKey
	ClientKeys                []clientauth.ClientKey
	ClientPublicKeysFile      string
	MasterKeysFile            string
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
	AccessLogAnchorInterval   time.Duration
}

func (c Config) TLSEnabled() bool {
	return c.TLSCertFile != "" && c.TLSKeyFile != ""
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
		ClientPublicKeysFile:      strings.TrimSpace(getenv(EnvClientPublicKeysFile)),
	}

	rawMasterKeys, err := secretValue(getenv, readFile, EnvMasterKeys, EnvMasterKeysFile)
	if err != nil {
		problems = append(problems, err)
	} else if cfg.MasterKeys, err = parseMasterKeys(rawMasterKeys); err != nil {
		problems = append(problems, err)
	}

	rawClientPublicKeys, err := secretValue(getenv, readFile, EnvClientPublicKeys, EnvClientPublicKeysFile)
	if err != nil {
		problems = append(problems, err)
	} else if cfg.ClientKeys, err = ParseClientPublicKeys(rawClientPublicKeys); err != nil {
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
	if cfg.AccessLogAnchorInterval, err = parseDuration(getenv(EnvAccessLogAnchorInterval), EnvAccessLogAnchorInterval, DefaultAccessLogAnchorInterval, MaxAccessLogAnchorInterval); err != nil {
		problems = append(problems, err)
	} else if cfg.AccessLogAnchorInterval < MinAccessLogAnchorInterval {
		problems = append(problems, fmt.Errorf("%s must be at least %s", EnvAccessLogAnchorInterval, MinAccessLogAnchorInterval))
	}

	if len(problems) > 0 {
		return Config{}, fmt.Errorf("invalid configuration: %w", errors.Join(problems...))
	}
	return cfg, nil
}

func SecretFileWarnings(cfg Config) []string {
	var warnings []string
	for _, path := range []string{cfg.MasterKeysFile, cfg.TLSKeyFile} {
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

func ReadClientPublicKeysFile(path string, readFile func(string) ([]byte, error)) ([]clientauth.ClientKey, error) {
	content, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: cannot read the file %q", EnvClientPublicKeysFile, path)
	}
	return ParseClientPublicKeys(strings.TrimSpace(string(content)))
}

func ParseClientPublicKeys(raw string) ([]clientauth.ClientKey, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("%s or %s is required: a semicolon-separated list of %s entries; entries are read-only unless they end in :provision or :write", EnvClientPublicKeys, EnvClientPublicKeysFile, clientKeyEntryForm)
	}
	var problems []error
	var clientKeys []clientauth.ClientKey
	seenIDs := map[string]bool{}
	seenSigningKeys := map[string]bool{}
	for index, entry := range strings.Split(raw, ";") {
		position := index + 1
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		id, rest, found := strings.Cut(entry, "=")
		id = strings.TrimSpace(id)
		separator := strings.LastIndex(rest, "@")
		if !found || separator < 0 {
			problems = append(problems, fmt.Errorf("client public key entry %d is not in the form %s", position, clientKeyEntryForm))
			continue
		}
		if !identifierPattern.MatchString(id) {
			problems = append(problems, fmt.Errorf("client public key entry %d has an invalid id: use 1 to 64 characters from A-Z a-z 0-9 . _ -", position))
			continue
		}
		if seenIDs[id] {
			problems = append(problems, fmt.Errorf("client public key entry %d repeats the id %q", position, id))
			continue
		}
		seenIDs[id] = true
		signingKey, sealingKey, err := clientauth.ParsePublicKeyLine(rest[:separator])
		if err != nil {
			problems = append(problems, fmt.Errorf("client public key entry %d (id %q): %w", position, id, err))
			continue
		}
		if seenSigningKeys[string(signingKey)] {
			problems = append(problems, fmt.Errorf("client public key entry %d (id %q) reuses the public key of another entry", position, id))
			continue
		}
		seenSigningKeys[string(signingKey)] = true
		scope, err := parseAccessScope(rest[separator+1:])
		if err != nil {
			problems = append(problems, fmt.Errorf("client public key entry %d (id %q): %w", position, id, err))
			continue
		}
		clientKeys = append(clientKeys, clientauth.ClientKey{ID: id, SigningKey: signingKey, SealingKey: sealingKey, Scope: scope})
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	if len(clientKeys) == 0 {
		return nil, fmt.Errorf("%s or %s has no entries", EnvClientPublicKeys, EnvClientPublicKeysFile)
	}
	return clientKeys, nil
}

func parseAccessScope(raw string) (clientauth.AccessScope, error) {
	scope := clientauth.AccessScope{}
	raw = strings.TrimSpace(raw)
	switch {
	case strings.HasSuffix(raw, writeScopeSuffix):
		scope.Level = clientauth.AccessLevelWrite
		raw = strings.TrimSuffix(raw, writeScopeSuffix)
	case strings.HasSuffix(raw, provisionScopeSuffix):
		scope.Level = clientauth.AccessLevelProvision
		raw = strings.TrimSuffix(raw, provisionScopeSuffix)
	case strings.HasSuffix(raw, readScopeSuffix):
		raw = strings.TrimSuffix(raw, readScopeSuffix)
	}
	if strings.Contains(raw, ":") {
		return clientauth.AccessScope{}, errors.New("the only scope suffixes are :read (the default, read-only), :provision (read and provision tenants) and :write (also create new generations)")
	}
	if raw == allTenantsWildcard {
		scope.AllTenants = true
		return scope, nil
	}
	for _, tenant := range strings.Split(raw, tenantSeparator) {
		tenant = strings.TrimSpace(tenant)
		if !tenantPattern.MatchString(tenant) {
			return clientauth.AccessScope{}, errors.New("tenants must be * or a | separated list of 1 to 128 characters from A-Z a-z 0-9 . _ -")
		}
		scope.Tenants = append(scope.Tenants, tenant)
	}
	return scope, nil
}
