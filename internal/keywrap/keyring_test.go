package keywrap

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func fakeMasterKey(id string, fill byte) MasterKey {
	return MasterKey{ID: id, Material: bytes.Repeat([]byte{fill}, MasterKeySize)}
}

func fakeDataKey() []byte {
	return bytes.Repeat([]byte{0x5a}, 64)
}

func TestWrapAndUnwrapRoundTrip(t *testing.T) {
	keyring, err := NewKeyring([]MasterKey{fakeMasterKey("current", 1), fakeMasterKey("previous", 2)})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	wrapped, masterKeyID, err := keyring.Wrap(fakeDataKey(), "dk_one", "acme")
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if masterKeyID != "current" {
		t.Fatalf("wrapped with %q, want the first master key", masterKeyID)
	}
	if bytes.Contains(wrapped, fakeDataKey()) {
		t.Fatal("wrapped key contains the plaintext data key")
	}
	unwrapped, err := keyring.Unwrap(wrapped, masterKeyID, "dk_one", "acme")
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(unwrapped, fakeDataKey()) {
		t.Fatal("unwrapped key differs from the original")
	}
}

func TestUnwrapRejectsAlteredContext(t *testing.T) {
	keyring, _ := NewKeyring([]MasterKey{fakeMasterKey("current", 1)})
	wrapped, masterKeyID, _ := keyring.Wrap(fakeDataKey(), "dk_one", "acme")

	cases := map[string]func() ([]byte, error){
		"other tenant": func() ([]byte, error) { return keyring.Unwrap(wrapped, masterKeyID, "dk_one", "globex") },
		"other key id": func() ([]byte, error) { return keyring.Unwrap(wrapped, masterKeyID, "dk_two", "acme") },
		"truncated":    func() ([]byte, error) { return keyring.Unwrap(wrapped[:10], masterKeyID, "dk_one", "acme") },
		"tampered": func() ([]byte, error) {
			tampered := bytes.Clone(wrapped)
			tampered[len(tampered)-1] ^= 0xff
			return keyring.Unwrap(tampered, masterKeyID, "dk_one", "acme")
		},
	}
	for name, unwrap := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := unwrap(); !errors.Is(err, ErrUnwrapFailed) {
				t.Fatalf("got %v, want ErrUnwrapFailed", err)
			}
		})
	}
}

func TestUnwrapWithWrongMasterKeyMaterialFailsWithoutLeakingKeys(t *testing.T) {
	original, _ := NewKeyring([]MasterKey{fakeMasterKey("current", 1)})
	wrapped, masterKeyID, _ := original.Wrap(fakeDataKey(), "dk_one", "acme")

	impostor, _ := NewKeyring([]MasterKey{fakeMasterKey("current", 9)})
	_, err := impostor.Unwrap(wrapped, masterKeyID, "dk_one", "acme")
	if !errors.Is(err, ErrUnwrapFailed) {
		t.Fatalf("got %v, want ErrUnwrapFailed", err)
	}
	if strings.Contains(err.Error(), string(fakeDataKey())) || strings.Contains(err.Error(), string(fakeMasterKey("", 9).Material)) {
		t.Fatal("error message contains key material")
	}
}

func TestUnwrapWithUnknownMasterKey(t *testing.T) {
	keyring, _ := NewKeyring([]MasterKey{fakeMasterKey("current", 1)})
	if _, err := keyring.Unwrap(make([]byte, 64), "retired", "dk_one", "acme"); !errors.Is(err, ErrMasterKeyNotConfigured) {
		t.Fatalf("got %v, want ErrMasterKeyNotConfigured", err)
	}
}

func TestNewKeyringValidatesInput(t *testing.T) {
	if _, err := NewKeyring(nil); !errors.Is(err, ErrNoMasterKeys) {
		t.Fatalf("got %v, want ErrNoMasterKeys", err)
	}
	if _, err := NewKeyring([]MasterKey{{ID: "short", Material: []byte("too short")}}); err == nil {
		t.Fatal("accepted a short master key")
	}
	if _, err := NewKeyring([]MasterKey{fakeMasterKey("same", 1), fakeMasterKey("same", 2)}); err == nil {
		t.Fatal("accepted a repeated master key id")
	}
}
