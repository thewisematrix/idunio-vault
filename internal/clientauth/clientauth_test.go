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
	request := signed(t, client, "POST", "/v1/data-keys/batch-get?x=1", []byte(`{"a":1}`), now)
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
		"path altered":        {func(r *SignedRequest) { r.RequestURI = "/v1/tenants/other/data-keys" }, ErrInvalidSignature},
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
			request := signed(t, client, "POST", "/v1/tenants/acme/data-keys", []byte(`{"a":1}`), now)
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

func TestSealedDataKeyOpensOnlyWithTheRightKeyAndBinding(t *testing.T) {
	client := newTestClient(t, "app", AccessScope{AllTenants: true})
	other := newTestClient(t, "other", AccessScope{AllTenants: true})
	dataKey := bytes.Repeat([]byte{0x42}, 64)
	binding := SealBinding{ClientKeyID: "app", RequestNonce: "nonce", Tenant: "acme", KeyID: "dk_one", Generation: 2, CreatedAt: "2026-12-11T10:00:00Z"}
	sealed, err := SealDataKey(client.public.SealingKey, binding, dataKey)
	if err != nil {
		t.Fatalf("SealDataKey: %v", err)
	}
	if strings.Contains(sealed, encode(dataKey)) {
		t.Fatal("sealed value contains the data key")
	}
	opened, err := OpenSealedDataKey(client.private.SealingKey, binding, sealed)
	if err != nil || !bytes.Equal(opened, dataKey) {
		t.Fatalf("right key did not open: %v", err)
	}
	if _, err := OpenSealedDataKey(other.private.SealingKey, binding, sealed); !errors.Is(err, ErrSealedDataKeyDoesNotOpen) {
		t.Fatalf("other key opened the sealed data key: %v", err)
	}
	for name, alter := range map[string]func(*SealBinding){
		"tenant":     func(b *SealBinding) { b.Tenant = "globex" },
		"key id":     func(b *SealBinding) { b.KeyID = "dk_two" },
		"nonce":      func(b *SealBinding) { b.RequestNonce = "other" },
		"client key": func(b *SealBinding) { b.ClientKeyID = "other" },
		"generation": func(b *SealBinding) { b.Generation = 3 },
	} {
		altered := binding
		alter(&altered)
		if _, err := OpenSealedDataKey(client.private.SealingKey, altered, sealed); !errors.Is(err, ErrSealedDataKeyDoesNotOpen) {
			t.Fatalf("binding with another %s opened: %v", name, err)
		}
	}
	if _, err := OpenSealedDataKey(client.private.SealingKey, binding, "!!"); !errors.Is(err, ErrSealedDataKeyDoesNotOpen) {
		t.Fatal("malformed sealed value opened")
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
