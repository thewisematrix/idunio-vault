package admincli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/clientauth"
)

const (
	EnvURL                  = "VAULT_ADMIN_URL"
	EnvClientKeyID          = "VAULT_ADMIN_CLIENT_KEY_ID"
	EnvPrivateKey           = "VAULT_ADMIN_CLIENT_PRIVATE_KEY"
	EnvPrivateKeyFile       = "VAULT_ADMIN_CLIENT_PRIVATE_KEY_FILE"
	EnvCAFile               = "VAULT_ADMIN_CA_FILE"
	EnvTLSClientCertFile    = "VAULT_ADMIN_TLS_CLIENT_CERT_FILE"
	EnvTLSClientKeyFile     = "VAULT_ADMIN_TLS_CLIENT_KEY_FILE"
	EnvAllowPlaintextHTTP   = "VAULT_ADMIN_ALLOW_PLAINTEXT_HTTP"
	defaultTimeout          = 30 * time.Second
	maxResponseBytes        = 8 << 20
	signedBeforeStartCode   = "request_signed_before_vault_start"
	privateLineOutputPrefix = "private="
	retryAfterRestartDelay  = 1100 * time.Millisecond
)

const usage = `idunio-vault admin: provision tenants and rotate their keys through the vault API.
Every command signs its request with a client key whose scope in VAULT_CLIENT_PUBLIC_KEYS ends in :write.

Usage:
  idunio-vault admin provision-tenant <tenant>                   Create the index, encryption and quarantine keys a tenant lacks (safe to repeat).
  idunio-vault admin create-next-generation <tenant> <purpose>   Create the next generation of index, encryption or quarantine and make it active.
  idunio-vault admin list-keys <tenant>                          List the keys of a tenant: id, purpose, generation, active flag, creation time. Never key material.
  idunio-vault admin get-quarantine-public-key <tenant>          Print the active quarantine public key of a tenant.
  idunio-vault admin status                                      Show the detailed status of the vault: lease, key creation, replication, rewrap, disk and warnings.

Options (each also read from the environment variable in brackets):
  --vault-url <url>                 Base URL of the vault, https://... [VAULT_ADMIN_URL]
  --client-key-id <id>              Client key id configured with :write [VAULT_ADMIN_CLIENT_KEY_ID]
  --private-key-file <path>         File with the private line of that client key [VAULT_ADMIN_CLIENT_PRIVATE_KEY_FILE];
                                    or put the private line itself in VAULT_ADMIN_CLIENT_PRIVATE_KEY
  --ca-file <path>                  PEM bundle that signs the vault certificate, when it is not publicly trusted [VAULT_ADMIN_CA_FILE]
  --tls-client-cert-file <path>     Client certificate, when the vault requires one [VAULT_ADMIN_TLS_CLIENT_CERT_FILE]
  --tls-client-key-file <path>      Its private key [VAULT_ADMIN_TLS_CLIENT_KEY_FILE]
  --allow-plaintext-http            Accept an http:// URL, only behind a proxy that terminates TLS [VAULT_ADMIN_ALLOW_PLAINTEXT_HTTP=true]
  --timeout <duration>              Deadline of each request (default 30s)
  --json                            Print the JSON response of the vault instead of a table
`

type Environment struct {
	Getenv      func(string) string
	ReadFile    func(string) ([]byte, error)
	Output      io.Writer
	ErrorOutput io.Writer
	HTTPClient  *http.Client
	Now         func() time.Time
	Sleep       func(time.Duration)
}

type options struct {
	vaultURL           string
	clientKeyID        string
	privateKeyFile     string
	caFile             string
	tlsClientCertFile  string
	tlsClientKeyFile   string
	allowPlaintextHTTP bool
	timeout            time.Duration
	json               bool
}

type command struct {
	name      string
	arguments []string
	run       func(ctx context.Context, client *client, arguments []string, output io.Writer, asJSON bool) error
}

var commands = []command{
	{name: "provision-tenant", arguments: []string{"tenant"}, run: provisionTenant},
	{name: "create-next-generation", arguments: []string{"tenant", "purpose"}, run: createNextGeneration},
	{name: "list-keys", arguments: []string{"tenant"}, run: listKeys},
	{name: "get-quarantine-public-key", arguments: []string{"tenant"}, run: getQuarantinePublicKey},
	{name: "status", arguments: nil, run: showStatus},
}

func Run(ctx context.Context, arguments []string, environment Environment) int {
	if environment.Now == nil {
		environment.Now = time.Now
	}
	if environment.Sleep == nil {
		environment.Sleep = time.Sleep
	}
	if len(arguments) == 0 || arguments[0] == "help" || arguments[0] == "-h" || arguments[0] == "--help" {
		fmt.Fprint(environment.Output, usage)
		if len(arguments) == 0 {
			return 2
		}
		return 0
	}
	parsed, positional, err := parseOptions(arguments, environment.Getenv)
	if err != nil {
		fmt.Fprintf(environment.ErrorOutput, "error: %v\n\n%s", err, usage)
		return 2
	}
	if len(positional) == 0 {
		fmt.Fprintf(environment.ErrorOutput, "error: no admin command given\n\n%s", usage)
		return 2
	}
	var selected *command
	for index := range commands {
		if commands[index].name == positional[0] {
			selected = &commands[index]
		}
	}
	if selected == nil {
		fmt.Fprintf(environment.ErrorOutput, "unknown admin command %q\n\n%s", positional[0], usage)
		return 2
	}
	positional = positional[1:]
	if len(positional) != len(selected.arguments) {
		err = fmt.Errorf("%s needs %s", selected.name, "<"+strings.Join(selected.arguments, "> <")+">")
	}
	if err != nil {
		fmt.Fprintf(environment.ErrorOutput, "error: %v\n\n%s", err, usage)
		return 2
	}
	client, err := newClient(parsed, environment)
	if err != nil {
		fmt.Fprintf(environment.ErrorOutput, "error: %v\n", err)
		return 2
	}
	requestContext, cancel := context.WithTimeout(ctx, parsed.timeout)
	defer cancel()
	if err := selected.run(requestContext, client, positional, environment.Output, parsed.json); err != nil {
		fmt.Fprintf(environment.ErrorOutput, "error: %v\n", err)
		return 1
	}
	return 0
}

func parseOptions(arguments []string, getenv func(string) string) (options, []string, error) {
	parsed := options{
		vaultURL:          strings.TrimSpace(getenv(EnvURL)),
		clientKeyID:       strings.TrimSpace(getenv(EnvClientKeyID)),
		privateKeyFile:    strings.TrimSpace(getenv(EnvPrivateKeyFile)),
		caFile:            strings.TrimSpace(getenv(EnvCAFile)),
		tlsClientCertFile: strings.TrimSpace(getenv(EnvTLSClientCertFile)),
		tlsClientKeyFile:  strings.TrimSpace(getenv(EnvTLSClientKeyFile)),
		timeout:           defaultTimeout,
	}
	if raw := strings.TrimSpace(getenv(EnvAllowPlaintextHTTP)); raw != "" {
		parsed.allowPlaintextHTTP = raw == "true"
	}
	flags := flag.NewFlagSet("idunio-vault admin", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&parsed.vaultURL, "vault-url", parsed.vaultURL, "")
	flags.StringVar(&parsed.clientKeyID, "client-key-id", parsed.clientKeyID, "")
	flags.StringVar(&parsed.privateKeyFile, "private-key-file", parsed.privateKeyFile, "")
	flags.StringVar(&parsed.caFile, "ca-file", parsed.caFile, "")
	flags.StringVar(&parsed.tlsClientCertFile, "tls-client-cert-file", parsed.tlsClientCertFile, "")
	flags.StringVar(&parsed.tlsClientKeyFile, "tls-client-key-file", parsed.tlsClientKeyFile, "")
	flags.BoolVar(&parsed.allowPlaintextHTTP, "allow-plaintext-http", parsed.allowPlaintextHTTP, "")
	flags.DurationVar(&parsed.timeout, "timeout", parsed.timeout, "")
	flags.BoolVar(&parsed.json, "json", false, "")
	var positional []string
	remaining := arguments
	for {
		if err := flags.Parse(remaining); err != nil {
			return options{}, nil, err
		}
		if flags.NArg() == 0 {
			break
		}
		positional = append(positional, flags.Arg(0))
		remaining = flags.Args()[1:]
	}
	if parsed.timeout <= 0 {
		return options{}, nil, errors.New("--timeout must be greater than zero")
	}
	return parsed, positional, nil
}

type client struct {
	baseURL     string
	clientKeyID string
	keys        clientauth.ClientPrivateKeys
	http        *http.Client
	now         func() time.Time
	sleep       func(time.Duration)
}

func newClient(parsed options, environment Environment) (*client, error) {
	if parsed.vaultURL == "" {
		return nil, fmt.Errorf("set --vault-url or %s", EnvURL)
	}
	baseURL, err := url.Parse(parsed.vaultURL)
	if err != nil || baseURL.Host == "" || (baseURL.Scheme != "https" && baseURL.Scheme != "http") {
		return nil, errors.New("--vault-url must be an absolute https:// URL")
	}
	if baseURL.Scheme == "http" && !parsed.allowPlaintextHTTP {
		return nil, fmt.Errorf("--vault-url uses http://; use https:// or pass --allow-plaintext-http (or %s=true) when a proxy terminates TLS", EnvAllowPlaintextHTTP)
	}
	if parsed.clientKeyID == "" {
		return nil, fmt.Errorf("set --client-key-id or %s", EnvClientKeyID)
	}
	privateLine, err := readPrivateLine(parsed, environment)
	if err != nil {
		return nil, err
	}
	keys, err := clientauth.ParsePrivateKeyLine(privateLine)
	if err != nil {
		return nil, errors.New("the client private key is not a private line ed25519-seed:<...>.x25519-private:<...>")
	}
	httpClient := environment.HTTPClient
	if httpClient == nil {
		if httpClient, err = newHTTPClient(parsed, environment.ReadFile); err != nil {
			return nil, err
		}
	}
	return &client{
		baseURL:     strings.TrimSuffix(baseURL.String(), "/"),
		clientKeyID: parsed.clientKeyID,
		keys:        keys,
		http:        httpClient,
		now:         environment.Now,
		sleep:       environment.Sleep,
	}, nil
}

func readPrivateLine(parsed options, environment Environment) (string, error) {
	inline := strings.TrimSpace(environment.Getenv(EnvPrivateKey))
	switch {
	case inline != "" && parsed.privateKeyFile != "":
		return "", fmt.Errorf("set only one of %s and --private-key-file (%s)", EnvPrivateKey, EnvPrivateKeyFile)
	case inline != "":
		return strings.TrimPrefix(inline, privateLineOutputPrefix), nil
	case parsed.privateKeyFile != "":
		content, err := environment.ReadFile(parsed.privateKeyFile)
		if err != nil {
			return "", fmt.Errorf("cannot read the private key file %q", parsed.privateKeyFile)
		}
		for _, line := range strings.Split(string(content), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, privateLineOutputPrefix) || strings.HasPrefix(line, "ed25519-seed:") {
				return strings.TrimPrefix(line, privateLineOutputPrefix), nil
			}
		}
		return "", fmt.Errorf("the private key file %q has no private line", parsed.privateKeyFile)
	default:
		return "", fmt.Errorf("set --private-key-file, %s or %s", EnvPrivateKeyFile, EnvPrivateKey)
	}
}

func newHTTPClient(parsed options, readFile func(string) ([]byte, error)) (*http.Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if parsed.caFile != "" {
		bundle, err := readFile(parsed.caFile)
		if err != nil {
			return nil, fmt.Errorf("cannot read the CA file %q", parsed.caFile)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(bundle) {
			return nil, fmt.Errorf("the CA file %q has no PEM certificate", parsed.caFile)
		}
		tlsConfig.RootCAs = pool
	}
	if (parsed.tlsClientCertFile == "") != (parsed.tlsClientKeyFile == "") {
		return nil, errors.New("--tls-client-cert-file and --tls-client-key-file must be set together")
	}
	if parsed.tlsClientCertFile != "" {
		certificatePEM, certificateErr := readFile(parsed.tlsClientCertFile)
		keyPEM, keyErr := readFile(parsed.tlsClientKeyFile)
		if certificateErr != nil || keyErr != nil {
			return nil, errors.New("cannot read the TLS client certificate or its key")
		}
		certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
		if err != nil {
			return nil, errors.New("the TLS client certificate and key do not form a valid pair")
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	return &http.Client{Transport: transport}, nil
}

type vaultError struct {
	Status    int
	Code      string
	Message   string
	RequestID string
}

func (e *vaultError) Error() string {
	text := fmt.Sprintf("the vault answered %d %s: %s", e.Status, e.Code, e.Message)
	if e.RequestID != "" {
		text += " (request id " + e.RequestID + ")"
	}
	return text
}

func (c *client) send(ctx context.Context, method, requestURI string, body []byte) (int, []byte, error) {
	status, response, err := c.sendOnce(ctx, method, requestURI, body)
	var refused *vaultError
	if errors.As(err, &refused) && refused.Code == signedBeforeStartCode {
		c.sleep(retryAfterRestartDelay)
		return c.sendOnce(ctx, method, requestURI, body)
	}
	return status, response, err
}

func (c *client) sendOnce(ctx context.Context, method, requestURI string, body []byte) (int, []byte, error) {
	headers, err := clientauth.SignRequest(c.keys.SigningKey, c.clientKeyID, method, requestURI, body, c.now())
	if err != nil {
		return 0, nil, err
	}
	request, err := http.NewRequestWithContext(ctx, method, c.baseURL+requestURI, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set(clientauth.HeaderClientKeyID, headers.ClientKeyID)
	request.Header.Set(clientauth.HeaderTimestamp, headers.Timestamp)
	request.Header.Set(clientauth.HeaderNonce, headers.Nonce)
	request.Header.Set(clientauth.HeaderSignature, headers.Signature)
	response, err := c.http.Do(request)
	if err != nil {
		return 0, nil, fmt.Errorf("the vault could not be reached: %w", err)
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes))
	if err != nil {
		return 0, nil, fmt.Errorf("read the vault response: %w", err)
	}
	if response.StatusCode >= 300 {
		var decoded struct {
			Error struct {
				Code      string `json:"code"`
				Message   string `json:"message"`
				RequestID string `json:"request_id"`
			} `json:"error"`
		}
		_ = json.Unmarshal(responseBody, &decoded)
		requestID := decoded.Error.RequestID
		if requestID == "" {
			requestID = response.Header.Get("X-Request-Id")
		}
		return response.StatusCode, nil, &vaultError{Status: response.StatusCode, Code: decoded.Error.Code, Message: decoded.Error.Message, RequestID: requestID}
	}
	return response.StatusCode, responseBody, nil
}

type keyMetadata struct {
	KeyID      string `json:"key_id"`
	Tenant     string `json:"tenant"`
	Purpose    string `json:"purpose"`
	Generation int64  `json:"generation"`
	Algorithm  string `json:"algorithm"`
	IsActive   bool   `json:"is_active"`
	CreatedAt  string `json:"created_at"`
	PublicKey  string `json:"public_key"`
	WasCreated *bool  `json:"was_created"`
}

func printJSON(output io.Writer, body []byte) error {
	var indented bytes.Buffer
	if err := json.Indent(&indented, body, "", "  "); err != nil {
		return fmt.Errorf("the vault answered with invalid JSON: %w", err)
	}
	indented.WriteByte('\n')
	_, err := output.Write(indented.Bytes())
	return err
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func printKeyTable(output io.Writer, keys []keyMetadata) error {
	table := tabwriter.NewWriter(output, 0, 4, 2, ' ', 0)
	showCreated := len(keys) > 0 && keys[0].WasCreated != nil
	header := "PURPOSE\tKEY ID\tGENERATION\tACTIVE\tCREATED AT\tALGORITHM"
	if showCreated {
		header += "\tCREATED NOW"
	}
	fmt.Fprintln(table, header)
	for _, key := range keys {
		row := fmt.Sprintf("%s\t%s\t%d\t%s\t%s\t%s", key.Purpose, key.KeyID, key.Generation, yesNo(key.IsActive), key.CreatedAt, key.Algorithm)
		if showCreated {
			row += "\t" + yesNo(key.WasCreated != nil && *key.WasCreated)
		}
		fmt.Fprintln(table, row)
	}
	if err := table.Flush(); err != nil {
		return err
	}
	for _, key := range keys {
		if key.PublicKey != "" {
			fmt.Fprintf(output, "quarantine public key %s (generation %d): %s\n", key.KeyID, key.Generation, key.PublicKey)
		}
	}
	return nil
}

func tenantPath(tenant string) string {
	return "/v1/tenants/" + url.PathEscape(tenant)
}

func provisionTenant(ctx context.Context, c *client, arguments []string, output io.Writer, asJSON bool) error {
	_, body, err := c.send(ctx, http.MethodPost, tenantPath(arguments[0])+"/provision-keys", nil)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(output, body)
	}
	var decoded struct {
		Tenant string        `json:"tenant"`
		Keys   []keyMetadata `json:"keys"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return fmt.Errorf("the vault answered with an unexpected body: %w", err)
	}
	fmt.Fprintf(output, "tenant %s provisioned\n", decoded.Tenant)
	return printKeyTable(output, decoded.Keys)
}

func createNextGeneration(ctx context.Context, c *client, arguments []string, output io.Writer, asJSON bool) error {
	_, body, err := c.send(ctx, http.MethodPost, tenantPath(arguments[0])+"/keys/"+url.PathEscape(arguments[1])+"/create-next-generation", nil)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(output, body)
	}
	var decoded struct {
		Key keyMetadata `json:"key"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return fmt.Errorf("the vault answered with an unexpected body: %w", err)
	}
	fmt.Fprintf(output, "generation %d of the %s key of tenant %s is now active\n", decoded.Key.Generation, decoded.Key.Purpose, decoded.Key.Tenant)
	return printKeyTable(output, []keyMetadata{decoded.Key})
}

func listKeys(ctx context.Context, c *client, arguments []string, output io.Writer, asJSON bool) error {
	_, body, err := c.send(ctx, http.MethodGet, tenantPath(arguments[0])+"/keys", nil)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(output, body)
	}
	var decoded struct {
		Tenant string        `json:"tenant"`
		Keys   []keyMetadata `json:"keys"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return fmt.Errorf("the vault answered with an unexpected body: %w", err)
	}
	if len(decoded.Keys) == 0 {
		fmt.Fprintf(output, "tenant %s has no keys; run provision-tenant\n", decoded.Tenant)
		return nil
	}
	fmt.Fprintf(output, "tenant %s\n", decoded.Tenant)
	return printKeyTable(output, decoded.Keys)
}

func getQuarantinePublicKey(ctx context.Context, c *client, arguments []string, output io.Writer, asJSON bool) error {
	_, body, err := c.send(ctx, http.MethodGet, tenantPath(arguments[0])+"/quarantine-public-key", nil)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(output, body)
	}
	var decoded struct {
		QuarantinePublicKey struct {
			KeyID      string `json:"key_id"`
			Tenant     string `json:"tenant"`
			Generation int64  `json:"generation"`
			PublicKey  string `json:"public_key"`
			KEM        string `json:"kem"`
			Sealing    string `json:"sealing"`
			CreatedAt  string `json:"created_at"`
		} `json:"quarantine_public_key"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return fmt.Errorf("the vault answered with an unexpected body: %w", err)
	}
	key := decoded.QuarantinePublicKey
	fmt.Fprintf(output, "tenant %s\nkey_id %s\ngeneration %d\ncreated_at %s\nkem %s\nsealing %s\npublic_key %s\n", key.Tenant, key.KeyID, key.Generation, key.CreatedAt, key.KEM, key.Sealing, key.PublicKey)
	return nil
}

type vaultStatus struct {
	Status              string `json:"status"`
	Reason              string `json:"reason"`
	InstanceLeaseHeld   bool   `json:"instance_lease_held"`
	TenantKeyCreation   string `json:"tenant_key_creation"`
	DatabaseReplication struct {
		Running                 bool    `json:"running"`
		Healthy                 bool    `json:"healthy"`
		LastSuccessfulSyncAt    string  `json:"last_successful_sync_at"`
		SecondsSinceLastSuccess float64 `json:"seconds_since_last_success"`
	} `json:"database_replication"`
	TenantKeysNeedingRewrap int      `json:"tenant_keys_needing_rewrap"`
	PendingCommitMarkers    int      `json:"pending_commit_markers"`
	LastAccessLogAnchorAt   string   `json:"last_access_log_anchor_at"`
	DataDirectoryFreeBytes  uint64   `json:"data_directory_free_bytes"`
	Warnings                []string `json:"warnings"`
}

func orNever(value string) string {
	if value == "" {
		return "never"
	}
	return value
}

func showStatus(ctx context.Context, c *client, _ []string, output io.Writer, asJSON bool) error {
	_, body, err := c.send(ctx, http.MethodGet, "/v1/status", nil)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(output, body)
	}
	var decoded vaultStatus
	if err := json.Unmarshal(body, &decoded); err != nil {
		return fmt.Errorf("the vault answered with an unexpected body: %w", err)
	}
	status := decoded.Status
	if decoded.Reason != "" {
		status += " (" + decoded.Reason + ")"
	}
	replication := decoded.DatabaseReplication
	table := tabwriter.NewWriter(output, 0, 4, 2, ' ', 0)
	fmt.Fprintf(table, "status\t%s\n", status)
	fmt.Fprintf(table, "instance lease held\t%s\n", yesNo(decoded.InstanceLeaseHeld))
	fmt.Fprintf(table, "tenant key creation\t%s\n", decoded.TenantKeyCreation)
	fmt.Fprintf(table, "database replication running\t%s\n", yesNo(replication.Running))
	fmt.Fprintf(table, "database replication healthy\t%s\n", yesNo(replication.Healthy))
	fmt.Fprintf(table, "last successful sync at\t%s\n", orNever(replication.LastSuccessfulSyncAt))
	fmt.Fprintf(table, "seconds since last successful sync\t%.0f\n", replication.SecondsSinceLastSuccess)
	fmt.Fprintf(table, "tenant keys needing rewrap\t%d\n", decoded.TenantKeysNeedingRewrap)
	fmt.Fprintf(table, "pending commit markers\t%d\n", decoded.PendingCommitMarkers)
	fmt.Fprintf(table, "last access log anchor at\t%s\n", orNever(decoded.LastAccessLogAnchorAt))
	fmt.Fprintf(table, "data directory free bytes\t%d\n", decoded.DataDirectoryFreeBytes)
	if err := table.Flush(); err != nil {
		return err
	}
	if len(decoded.Warnings) == 0 {
		fmt.Fprintln(output, "warnings: none")
		return nil
	}
	fmt.Fprintln(output, "warnings:")
	for _, warning := range decoded.Warnings {
		fmt.Fprintf(output, "  - %s\n", warning)
	}
	return nil
}
