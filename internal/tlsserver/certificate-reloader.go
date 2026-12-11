package tlsserver

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

const certificateCheckInterval = 30 * time.Second

type fileStamp struct {
	modified time.Time
	size     int64
}

type CertificateReloader struct {
	certificateFile string
	keyFile         string
	logger          *slog.Logger
	now             func() time.Time

	mu          sync.Mutex
	certificate *tls.Certificate
	stamps      [2]fileStamp
	lastCheck   time.Time
}

func NewCertificateReloader(certificateFile, keyFile string, logger *slog.Logger) (*CertificateReloader, error) {
	reloader := &CertificateReloader{certificateFile: certificateFile, keyFile: keyFile, logger: logger, now: time.Now}
	stamps, err := reloader.currentStamps()
	if err != nil {
		return nil, err
	}
	if err := reloader.load(stamps); err != nil {
		return nil, err
	}
	reloader.lastCheck = reloader.now()
	return reloader, nil
}

func (r *CertificateReloader) currentStamps() ([2]fileStamp, error) {
	var stamps [2]fileStamp
	for index, path := range []string{r.certificateFile, r.keyFile} {
		info, err := os.Stat(path)
		if err != nil {
			return stamps, fmt.Errorf("TLS file %q cannot be read", path)
		}
		stamps[index] = fileStamp{modified: info.ModTime(), size: info.Size()}
	}
	return stamps, nil
}

func (r *CertificateReloader) load(stamps [2]fileStamp) error {
	certificate, err := tls.LoadX509KeyPair(r.certificateFile, r.keyFile)
	if err != nil {
		return errors.New("the TLS certificate and key files do not form a valid pair")
	}
	r.certificate = &certificate
	r.stamps = stamps
	return nil
}

func (r *CertificateReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.now().Sub(r.lastCheck) >= certificateCheckInterval {
		r.lastCheck = r.now()
		stamps, err := r.currentStamps()
		if err != nil {
			r.logger.Error("TLS files cannot be read; serving the certificate already loaded", "error", err)
		} else if stamps != r.stamps {
			if err := r.load(stamps); err != nil {
				r.logger.Error("new TLS files are invalid; serving the certificate already loaded", "error", err)
			} else {
				r.logger.Info("TLS certificate reloaded", "certificate_file", r.certificateFile)
			}
		}
	}
	return r.certificate, nil
}

func ServerConfig(reloader *CertificateReloader, clientCAFile string) (*tls.Config, error) {
	config := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: reloader.GetCertificate,
	}
	if clientCAFile == "" {
		return config, nil
	}
	pem, err := os.ReadFile(clientCAFile)
	if err != nil {
		return nil, fmt.Errorf("TLS client CA file %q cannot be read", clientCAFile)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("TLS client CA file %q has no PEM certificates", clientCAFile)
	}
	config.ClientCAs = pool
	config.ClientAuth = tls.RequireAndVerifyClientCert
	return config, nil
}
