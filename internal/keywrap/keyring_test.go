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

func fakeTenantKey() []byte {
	return bytes.Repeat([]byte{0x5a}, 32)
}

func currentContext() WrapContext {
	return WrapContext{KeyID: "ek_one", Tenant: "acme", Purpose: "encryption", Generation: 3, CreatedAt: "2026-12-11T10:00:00.000000000Z", Format: WrapFormatCurrent}
}

func TestWrapAndUnwrapRoundTrip(t *testing.T) {
	keyring, err := NewKeyring([]MasterKey{fakeMasterKey("current", 1), fakeMasterKey("previous", 2)})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	wrapped, masterKeyID, err := keyring.Wrap(fakeTenantKey(), currentContext())
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if masterKeyID != "current" {
		t.Fatalf("wrapped with %q, want the first master key", masterKeyID)
	}
	if bytes.Contains(wrapped, fakeTenantKey()) {
		t.Fatal("wrapped key contains the plaintext tenant key")
	}
	unwrapped, err := keyring.Unwrap(wrapped, masterKeyID, currentContext())
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(unwrapped, fakeTenantKey()) {
		t.Fatal("unwrapped key differs from the original")
	}
}

func TestWrapRefusesUnknownFormat(t *testing.T) {
	keyring, _ := NewKeyring([]MasterKey{fakeMasterKey("current", 1)})
	for _, format := range []int{0, 1, 2, 4} {
		wrapContext := currentContext()
		wrapContext.Format = format
		if _, _, err := keyring.Wrap(fakeTenantKey(), wrapContext); !errors.Is(err, ErrUnsupportedWrapFormat) {
			t.Fatalf("format %d got %v, want ErrUnsupportedWrapFormat", format, err)
		}
	}
}

func TestUnwrapRejectsAlteredContext(t *testing.T) {
	keyring, _ := NewKeyring([]MasterKey{fakeMasterKey("current", 1)})
	wrapped, masterKeyID, _ := keyring.Wrap(fakeTenantKey(), currentContext())

	altered := map[string]func(*WrapContext){
		"other tenant":     func(c *WrapContext) { c.Tenant = "globex" },
		"other key id":     func(c *WrapContext) { c.KeyID = "ek_two" },
		"other purpose":    func(c *WrapContext) { c.Purpose = "index" },
		"other generation": func(c *WrapContext) { c.Generation = 4 },
		"other created at": func(c *WrapContext) { c.CreatedAt = "2026-12-11T10:00:00.000000001Z" },
	}
	for name, alter := range altered {
		t.Run(name, func(t *testing.T) {
			wrapContext := currentContext()
			alter(&wrapContext)
			if _, err := keyring.Unwrap(wrapped, masterKeyID, wrapContext); !errors.Is(err, ErrUnwrapFailed) {
				t.Fatalf("got %v, want ErrUnwrapFailed", err)
			}
		})
	}
	t.Run("truncated", func(t *testing.T) {
		if _, err := keyring.Unwrap(wrapped[:10], masterKeyID, currentContext()); !errors.Is(err, ErrUnwrapFailed) {
			t.Fatalf("got %v, want ErrUnwrapFailed", err)
		}
	})
	t.Run("tampered", func(t *testing.T) {
		tampered := bytes.Clone(wrapped)
		tampered[len(tampered)-1] ^= 0xff
		if _, err := keyring.Unwrap(tampered, masterKeyID, currentContext()); !errors.Is(err, ErrUnwrapFailed) {
			t.Fatalf("got %v, want ErrUnwrapFailed", err)
		}
	})
	t.Run("unknown format", func(t *testing.T) {
		wrapContext := currentContext()
		wrapContext.Format = 9
		if _, err := keyring.Unwrap(wrapped, masterKeyID, wrapContext); !errors.Is(err, ErrUnsupportedWrapFormat) {
			t.Fatalf("got %v, want ErrUnsupportedWrapFormat", err)
		}
	})
}

func TestUnwrapWithWrongMasterKeyMaterialFailsWithoutLeakingKeys(t *testing.T) {
	original, _ := NewKeyring([]MasterKey{fakeMasterKey("current", 1)})
	wrapped, masterKeyID, _ := original.Wrap(fakeTenantKey(), currentContext())

	impostor, _ := NewKeyring([]MasterKey{fakeMasterKey("current", 9)})
	_, err := impostor.Unwrap(wrapped, masterKeyID, currentContext())
	if !errors.Is(err, ErrUnwrapFailed) {
		t.Fatalf("got %v, want ErrUnwrapFailed", err)
	}
	if strings.Contains(err.Error(), string(fakeTenantKey())) || strings.Contains(err.Error(), string(fakeMasterKey("", 9).Material)) {
		t.Fatal("error message contains key material")
	}
}

func TestUnwrapWithUnknownMasterKey(t *testing.T) {
	keyring, _ := NewKeyring([]MasterKey{fakeMasterKey("current", 1)})
	if _, err := keyring.Unwrap(make([]byte, 64), "retired", currentContext()); !errors.Is(err, ErrMasterKeyNotConfigured) {
		t.Fatalf("got %v, want ErrMasterKeyNotConfigured", err)
	}
}

func TestAccessLogMACKeysDifferPerMasterKeyAndNeverEqualTheMasterKey(t *testing.T) {
	keyring, _ := NewKeyring([]MasterKey{fakeMasterKey("current", 1), fakeMasterKey("previous", 2)})
	current, err := keyring.AccessLogMACKey("current")
	if err != nil {
		t.Fatalf("AccessLogMACKey: %v", err)
	}
	previous, _ := keyring.AccessLogMACKey("previous")
	if bytes.Equal(current, previous) || bytes.Equal(current, fakeMasterKey("", 1).Material) || len(current) != AccessLogMACKeySize {
		t.Fatal("access log keys must be distinct derived keys")
	}
	if _, err := keyring.AccessLogMACKey("retired"); !errors.Is(err, ErrMasterKeyNotConfigured) {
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
