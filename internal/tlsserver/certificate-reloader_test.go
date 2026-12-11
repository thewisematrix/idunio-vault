package tlsserver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeCertificate(t *testing.T, directory, commonName string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certificateFile := filepath.Join(directory, "tls.crt")
	keyFile := filepath.Join(directory, "tls.key")
	_ = os.WriteFile(certificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certificateFile, keyFile
}

func commonNameOf(t *testing.T, certificate *tls.Certificate) string {
	t.Helper()
	parsed, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return parsed.Subject.CommonName
}

func TestCertificateReloaderPicksUpRenewedFiles(t *testing.T) {
	directory := t.TempDir()
	certificateFile, keyFile := writeCertificate(t, directory, "first")
	var logs bytes.Buffer
	reloader, err := NewCertificateReloader(certificateFile, keyFile, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatalf("NewCertificateReloader: %v", err)
	}
	now := time.Now()
	reloader.now = func() time.Time { return now }
	certificate, _ := reloader.GetCertificate(nil)
	if commonNameOf(t, certificate) != "first" {
		t.Fatal("initial certificate not served")
	}

	writeCertificate(t, directory, "second")
	future := now.Add(time.Hour)
	_ = os.Chtimes(certificateFile, future, future)
	now = now.Add(certificateCheckInterval)
	certificate, _ = reloader.GetCertificate(nil)
	if commonNameOf(t, certificate) != "second" {
		t.Fatal("renewed certificate not served")
	}

	_ = os.WriteFile(keyFile, []byte("broken"), 0o600)
	_ = os.Chtimes(keyFile, future.Add(time.Hour), future.Add(time.Hour))
	now = now.Add(certificateCheckInterval)
	certificate, _ = reloader.GetCertificate(nil)
	if commonNameOf(t, certificate) != "second" {
		t.Fatal("an invalid renewal replaced the working certificate")
	}
	if bytes.Contains(logs.Bytes(), []byte("PRIVATE KEY")) {
		t.Fatal("logs contain key material")
	}
}

func TestNewCertificateReloaderRejectsInvalidFiles(t *testing.T) {
	directory := t.TempDir()
	certificateFile, keyFile := writeCertificate(t, directory, "first")
	_ = os.WriteFile(keyFile, []byte("broken"), 0o600)
	if _, err := NewCertificateReloader(certificateFile, keyFile, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("accepted an invalid key file")
	}
	if _, err := NewCertificateReloader(filepath.Join(directory, "missing"), keyFile, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("accepted a missing certificate file")
	}
}

func TestServerConfigRequiresTLS12AndOptionalClientCertificates(t *testing.T) {
	directory := t.TempDir()
	certificateFile, keyFile := writeCertificate(t, directory, "server")
	reloader, _ := NewCertificateReloader(certificateFile, keyFile, slog.New(slog.DiscardHandler))
	config, err := ServerConfig(reloader, "")
	if err != nil || config.MinVersion != tls.VersionTLS12 || config.ClientAuth != tls.NoClientCert {
		t.Fatalf("server config without client CA: %+v, %v", config, err)
	}
	config, err = ServerConfig(reloader, certificateFile)
	if err != nil || config.ClientAuth != tls.RequireAndVerifyClientCert || config.ClientCAs == nil {
		t.Fatalf("server config with client CA: %v", err)
	}
	if _, err := ServerConfig(reloader, keyFile); err == nil {
		t.Fatal("accepted a client CA file without certificates")
	}
}
