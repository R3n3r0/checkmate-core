package consegna

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// --- TLS ----------------------------------------------------------------------

// MaxCA e' la dimensione massima di un file di CA.
const MaxCA = 1 << 20

// OpzioniTLS sono le opzioni TLS comuni.
type OpzioniTLS struct {
	// CAFile e' un PEM con le CA da accettare oltre a quelle di sistema. Il
	// percorso e' assoluto e, per un plugin in un rootfs, e' interno al
	// rootfs (il plugin non vede altro).
	CAFile string
	// ServerName sostituisce il nome atteso nel certificato.
	ServerName string
	// SaltaVerifica spegne la verifica del certificato. Solo laboratorio.
	SaltaVerifica bool
}

// ConfigTLS costruisce la configurazione TLS: almeno TLS 1.2, CA aggiuntive
// da CAFile, verifica sempre attiva salvo SaltaVerifica.
func ConfigTLS(o OpzioniTLS) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: strings.TrimSpace(o.ServerName)}
	if o.SaltaVerifica {
		cfg.InsecureSkipVerify = true //nolint:gosec // scelta esplicita e documentata dell'operatore
	}
	if p := strings.TrimSpace(o.CAFile); p != "" {
		pool, err := LeggiCA(p)
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// LeggiCA legge un file PEM di CA. Il percorso deve essere assoluto e
// pulito (niente ".."), il file regolare e al massimo MaxCA byte. Le CA si
// aggiungono a quelle di sistema.
func LeggiCA(p string) (*x509.CertPool, error) {
	if !filepath.IsAbs(p) && !strings.HasPrefix(p, "/") {
		return nil, fmt.Errorf("ca_file deve essere un percorso assoluto (dentro il rootfs del plugin, se ne ha uno)")
	}
	if strings.Contains(filepath.ToSlash(p), "..") {
		return nil, fmt.Errorf("ca_file non deve contenere \"..\"")
	}
	st, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("ca_file non leggibile: %w", errors.Unwrap(err))
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("ca_file non e' un file regolare")
	}
	if st.Size() > MaxCA {
		return nil, fmt.Errorf("ca_file oltre %d byte", MaxCA)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("ca_file non leggibile: %w", errors.Unwrap(err))
	}
	defer f.Close()
	pem, err := io.ReadAll(io.LimitReader(f, MaxCA+1))
	if err != nil {
		return nil, fmt.Errorf("lettura di ca_file: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("ca_file non contiene certificati PEM validi")
	}
	return pool, nil
}
