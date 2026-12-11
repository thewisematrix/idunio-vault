package clientauth

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

type testClient struct {
	id      string
	private ClientPrivateKeys
	public  ClientKey
	line    string
}

func newTestClient(t *testing.T, id string, scope AccessScope) testClient {
	t.Helper()
	privateLine, publicLine, err := GenerateClientKeys()
	if err != nil {
		t.Fatalf("GenerateClientKeys: %v", err)
	}
	private, err := ParsePrivateKeyLine(privateLine)
	if err != nil {
		t.Fatalf("ParsePrivateKeyLine: %v", err)
	}
	signingKey, sealingKey, err := ParsePublicKeyLine(publicLine)
	if err != nil {
		t.Fatalf("ParsePublicKeyLine: %v", err)
	}
	return testClient{
		id:      id,
		private: private,
		public:  ClientKey{ID: id, SigningKey: signingKey, SealingKey: sealingKey, Scope: scope},
		line:    publicLine,
	}
}

func signed(t *testing.T, client testClient, method, uri string, body []byte, at time.Time) SignedRequest {
	t.Helper()
	headers, err := SignRequest(client.private.SigningKey, client.id, method, uri, body, at)
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	return SignedRequest{Method: method, RequestURI: uri, Body: body, ClientKeyID: headers.ClientKeyID, Timestamp: headers.Timestamp, Nonce: headers.Nonce, Signature: headers.Signature}
}

func TestKeyLinesRoundTrip(t *testing.T) {
	client := newTestClient(t, "app", AccessScope{AllTenants: true})
	if !strings.HasPrefix(client.line, "ed25519:") || !strings.Contains(client.line, ".x25519:") {
		t.Fatalf("unexpected public key line format: %q", client.line)
	}
	if FormatPublicKeyLine(client.public.SigningKey, client.public.SealingKey) != client.line {
		t.Fatal("public key line does not round trip")
	}
	for _, invalid := range []string{"", "ed25519:abc", "x25519:abc.ed25519:abc", "ed25519:" + strings.Repeat("A", 43) + ".x25519:short"} {
		if _, _, err := ParsePublicKeyLine(invalid); !errors.Is(err, ErrInvalidPublicKeyLine) {
			t.Fatalf("accepted invalid public key line %q", invalid)
		}
	}
	if _, err := ParsePrivateKeyLine(client.line); !errors.Is(err, ErrInvalidPrivateKeyLine) {
		t.Fatal("accepted a public line as a private line")
	}
}

func TestVerifierAcceptsValidSignatureOnce(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	client := newTestClient(t, "app", AccessScope{AllTenants: true})
	verifier := NewVerifier([]ClientKey{client.public}, func() time.Time { return now }, now.Add(-time.Hour))
	request := signed(t, client, "POST", "/v1/keys/batch-get?x=1", []byte(`{"a":1}`), now)
	verified, err := verifier.Verify(request)
	if err != nil || verified.ID != "app" {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if _, err := verifier.Verify(request); !errors.Is(err, ErrNonceReused) {
		t.Fatalf("replay got %v, want ErrNonceReused", err)
	}
}

func TestVerifierRejectsAlteredOrForeignRequests(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	client := newTestClient(t, "app", AccessScope{AllTenants: true})
	other := newTestClient(t, "other", AccessScope{AllTenants: true})
	verifier := NewVerifier([]ClientKey{client.public, other.public}, func() time.Time { return now }, now.Add(-time.Hour))

	cases := map[string]struct {
		alter func(*SignedRequest)
		want  error
	}{
		"body altered":        {func(r *SignedRequest) { r.Body = []byte(`{"a":2}`) }, ErrInvalidSignature},
		"path altered":        {func(r *SignedRequest) { r.RequestURI = "/v1/tenants/other/provision-keys" }, ErrInvalidSignature},
		"method altered":      {func(r *SignedRequest) { r.Method = "GET" }, ErrInvalidSignature},
		"claims another key":  {func(r *SignedRequest) { r.ClientKeyID = "other" }, ErrInvalidSignature},
		"unknown key":         {func(r *SignedRequest) { r.ClientKeyID = "stranger" }, ErrUnknownClientKey},
		"timestamp altered":   {func(r *SignedRequest) { r.Timestamp = "2026-12-11T10:00:01Z" }, ErrInvalidSignature},
		"no headers":          {func(r *SignedRequest) { *r = SignedRequest{Method: r.Method, RequestURI: r.RequestURI} }, ErrSignatureHeadersMissing},
		"missing signature":   {func(r *SignedRequest) { r.Signature = "" }, ErrMalformedSignedRequest},
		"malformed nonce":     {func(r *SignedRequest) { r.Nonce = "short" }, ErrMalformedSignedRequest},
		"non utc timestamp":   {func(r *SignedRequest) { r.Timestamp = "2026-12-11T07:00:00-03:00" }, ErrMalformedSignedRequest},
		"malformed signature": {func(r *SignedRequest) { r.Signature = "not-a-signature" }, ErrMalformedSignedRequest},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			request := signed(t, client, "POST", "/v1/tenants/acme/provision-keys", []byte(`{"a":1}`), now)
			testCase.alter(&request)
			if _, err := verifier.Verify(request); !errors.Is(err, testCase.want) {
				t.Fatalf("got %v, want %v", err, testCase.want)
			}
		})
	}
}

func TestVerifierRejectsClockSkew(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	client := newTestClient(t, "app", AccessScope{AllTenants: true})
	verifier := NewVerifier([]ClientKey{client.public}, func() time.Time { return now }, now.Add(-time.Hour))
	for _, at := range []time.Time{now.Add(-MaxClockSkew - time.Second), now.Add(MaxClockSkew + time.Second)} {
		if _, err := verifier.Verify(signed(t, client, "GET", "/v1/x", nil, at)); !errors.Is(err, ErrTimestampOutOfRange) {
			t.Fatalf("timestamp %v got %v, want ErrTimestampOutOfRange", at, err)
		}
	}
	if _, err := verifier.Verify(signed(t, client, "GET", "/v1/x", nil, now.Add(-MaxClockSkew+time.Second))); err != nil {
		t.Fatalf("timestamp inside the window rejected: %v", err)
	}
}

func TestVerifierRejectsRequestsSignedBeforeTheProcessStarted(t *testing.T) {
	startedAt := time.Date(2026, 12, 11, 10, 0, 0, 500_000_000, time.UTC)
	now := startedAt.Add(30 * time.Second)
	client := newTestClient(t, "app", AccessScope{AllTenants: true})
	verifier := NewVerifier([]ClientKey{client.public}, func() time.Time { return now }, startedAt)
	for _, at := range []time.Time{startedAt.Add(-2 * time.Minute), startedAt.Truncate(time.Second)} {
		if _, err := verifier.Verify(signed(t, client, "GET", "/v1/x", nil, at)); !errors.Is(err, ErrTimestampBeforeStart) {
			t.Fatalf("timestamp %v signed before the start got %v, want ErrTimestampBeforeStart", at, err)
		}
	}
	if _, err := verifier.Verify(signed(t, client, "GET", "/v1/x", nil, startedAt.Add(time.Second))); err != nil {
		t.Fatalf("request signed after the start rejected: %v", err)
	}
}

func TestVerifierReplaceClientKeysRevokesRemovedKey(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	client := newTestClient(t, "app", AccessScope{AllTenants: true})
	verifier := NewVerifier([]ClientKey{client.public}, func() time.Time { return now }, now.Add(-time.Hour))
	verifier.ReplaceClientKeys(nil)
	if _, err := verifier.Verify(signed(t, client, "GET", "/v1/x", nil, now)); !errors.Is(err, ErrUnknownClientKey) {
		t.Fatalf("revoked key got %v, want ErrUnknownClientKey", err)
	}
}

func TestNonceCacheRefusesWhenFull(t *testing.T) {
	cache := newNonceCache(2)
	now := time.Now()
	_ = cache.remember("a", now)
	_ = cache.remember("b", now)
	if err := cache.remember("c", now); !errors.Is(err, ErrNonceCacheFull) {
		t.Fatalf("got %v, want ErrNonceCacheFull", err)
	}
	if err := cache.remember("c", now.Add(nonceRetention+time.Second)); err != nil {
		t.Fatalf("expired nonces were not swept: %v", err)
	}
}

func TestSealedTenantKeyOpensOnlyWithTheRightKeyAndBinding(t *testing.T) {
	client := newTestClient(t, "app", AccessScope{AllTenants: true})
	other := newTestClient(t, "other", AccessScope{AllTenants: true})
	tenantKey := bytes.Repeat([]byte{0x42}, 32)
	binding := TenantKeySealBinding{ClientKeyID: "app", RequestNonce: "nonce", Tenant: "acme", Purpose: "index", KeyID: "ik_one", Generation: 2, CreatedAt: "2026-12-11T10:00:00Z"}
	sealed, err := SealTenantKey(client.public.SealingKey, binding, tenantKey)
	if err != nil {
		t.Fatalf("SealTenantKey: %v", err)
	}
	if strings.Contains(sealed, encode(tenantKey)) {
		t.Fatal("sealed value contains the tenant key")
	}
	opened, err := OpenSealedTenantKey(client.private.SealingKey, binding, sealed)
	if err != nil || !bytes.Equal(opened, tenantKey) {
		t.Fatalf("right key did not open: %v", err)
	}
	if _, err := OpenSealedTenantKey(other.private.SealingKey, binding, sealed); !errors.Is(err, ErrSealedKeyDoesNotOpen) {
		t.Fatalf("other key opened the sealed tenant key: %v", err)
	}
	for name, alter := range map[string]func(*TenantKeySealBinding){
		"tenant":     func(b *TenantKeySealBinding) { b.Tenant = "globex" },
		"purpose":    func(b *TenantKeySealBinding) { b.Purpose = "encryption" },
		"key id":     func(b *TenantKeySealBinding) { b.KeyID = "ik_two" },
		"nonce":      func(b *TenantKeySealBinding) { b.RequestNonce = "other" },
		"client key": func(b *TenantKeySealBinding) { b.ClientKeyID = "other" },
		"generation": func(b *TenantKeySealBinding) { b.Generation = 3 },
	} {
		altered := binding
		alter(&altered)
		if _, err := OpenSealedTenantKey(client.private.SealingKey, altered, sealed); !errors.Is(err, ErrSealedKeyDoesNotOpen) {
			t.Fatalf("binding with another %s opened: %v", name, err)
		}
	}
	if _, err := OpenSealedTenantKey(client.private.SealingKey, binding, "!!"); !errors.Is(err, ErrSealedKeyDoesNotOpen) {
		t.Fatal("malformed sealed value opened")
	}
}

func TestQuarantineBatchKeyRoundTrip(t *testing.T) {
	quarantinePrivate := bytes.Repeat([]byte{0x07}, 32)
	publicBytes, err := X25519PublicKeyBytes(quarantinePrivate)
	if err != nil {
		t.Fatalf("X25519PublicKeyBytes: %v", err)
	}
	quarantinePublic, err := ParseX25519PublicKey(EncodeKeyBytes(publicBytes))
	if err != nil {
		t.Fatalf("ParseX25519PublicKey: %v", err)
	}
	privateKey, err := X25519PrivateKey(quarantinePrivate)
	if err != nil {
		t.Fatalf("X25519PrivateKey: %v", err)
	}
	batchKey := bytes.Repeat([]byte{0x33}, 32)
	binding := QuarantineBatchKeyBinding{Tenant: "acme", QuarantineKeyID: "qk_one", BatchID: "batch-1"}
	sealed, err := SealQuarantineBatchKey(quarantinePublic, binding, batchKey)
	if err != nil {
		t.Fatalf("SealQuarantineBatchKey: %v", err)
	}
	opened, err := OpenQuarantineBatchKey(privateKey, binding, sealed)
	if err != nil || !bytes.Equal(opened, batchKey) {
		t.Fatalf("quarantine private key did not open the batch key: %v", err)
	}
	for name, altered := range map[string]QuarantineBatchKeyBinding{
		"tenant":            {Tenant: "globex", QuarantineKeyID: "qk_one", BatchID: "batch-1"},
		"quarantine key id": {Tenant: "acme", QuarantineKeyID: "qk_two", BatchID: "batch-1"},
		"batch id":          {Tenant: "acme", QuarantineKeyID: "qk_one", BatchID: "batch-2"},
	} {
		if _, err := OpenQuarantineBatchKey(privateKey, altered, sealed); !errors.Is(err, ErrSealedKeyDoesNotOpen) {
			t.Fatalf("batch key opened with another %s", name)
		}
	}
	if _, err := OpenSealedTenantKey(privateKey, TenantKeySealBinding{Tenant: "acme"}, sealed); err == nil {
		t.Fatal("a sealed batch key opened as a sealed tenant key")
	}

	client := newTestClient(t, "app", AccessScope{AllTenants: true})
	unsealedBinding := UnsealedBatchKeyBinding{ClientKeyID: "app", RequestNonce: "nonce", Tenant: "acme", QuarantineKeyID: "qk_one", BatchID: "batch-1"}
	resealed, err := SealUnsealedBatchKey(client.public.SealingKey, unsealedBinding, batchKey)
	if err != nil {
		t.Fatalf("SealUnsealedBatchKey: %v", err)
	}
	reopened, err := OpenUnsealedBatchKey(client.private.SealingKey, unsealedBinding, resealed)
	if err != nil || !bytes.Equal(reopened, batchKey) {
		t.Fatalf("client could not open the resealed batch key: %v", err)
	}
	otherRequest := unsealedBinding
	otherRequest.RequestNonce = "another"
	if _, err := OpenUnsealedBatchKey(client.private.SealingKey, otherRequest, resealed); !errors.Is(err, ErrSealedKeyDoesNotOpen) {
		t.Fatal("resealed batch key opened outside its request")
	}
	if _, err := ParseX25519PublicKey("short"); !errors.Is(err, ErrInvalidX25519PublicKey) {
		t.Fatal("accepted a malformed x25519 public key")
	}
	if _, err := X25519PrivateKey([]byte("short")); !errors.Is(err, ErrInvalidX25519PrivateKey) {
		t.Fatal("accepted a short x25519 private key")
	}
}

func TestAccessScope(t *testing.T) {
	scope := AccessScope{Tenants: []string{"acme"}}
	if !scope.AllowsTenant("acme") || scope.AllowsTenant("globex") {
		t.Fatal("tenant list scope wrong")
	}
	if !(AccessScope{AllTenants: true}).AllowsTenant("anything") {
		t.Fatal("wildcard scope wrong")
	}
}

func TestAccessLevels(t *testing.T) {
	for _, testCase := range []struct {
		level        AccessLevel
		name         string
		canProvision bool
		canWrite     bool
	}{
		{AccessLevelRead, "read", false, false},
		{AccessLevelProvision, "provision", true, false},
		{AccessLevelWrite, "write", true, true},
	} {
		scope := AccessScope{AllTenants: true, Level: testCase.level}
		if scope.Level.Name() != testCase.name || scope.CanProvision() != testCase.canProvision || scope.CanWrite() != testCase.canWrite {
			t.Fatalf("level %d: name %q, provision %v, write %v", testCase.level, scope.Level.Name(), scope.CanProvision(), scope.CanWrite())
		}
	}
	if (AccessScope{}).Level != AccessLevelRead {
		t.Fatal("the zero scope must be read-only")
	}
}
