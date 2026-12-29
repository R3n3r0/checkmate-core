package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

func preparaTLS(o *oggetto) error {
	grezzo := strings.TrimSpace(o.Bersaglio)
	porta := 443
	host := grezzo
	if strings.Contains(grezzo, "://") {
		u, err := url.Parse(grezzo)
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("URL non valida: %s", netguard.Oscura(grezzo))
		}
		host = u.Hostname()
		if p := u.Port(); p != "" {
			porta, _ = strconv.Atoi(p)
		}
	} else if h, p, err := net.SplitHostPort(grezzo); err == nil {
		host = h
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("porta non valida in %q", tronca(grezzo, 80))
		}
		porta = n
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if !hostValido(host) {
		return fmt.Errorf("host non valido: %q", tronca(host, 80))
	}
	if o.Porta < 0 || o.Porta > 65535 {
		return fmt.Errorf("port %d fuori scala (1-65535)", o.Porta)
	}
	if o.Porta > 0 {
		porta = o.Porta
	}
	switch strings.ToLower(strings.TrimSpace(o.ImprontaDi)) {
	case "", "certificate":
		o.ImprontaDi = "certificate"
	case "public-key":
		o.ImprontaDi = "public-key"
	default:
		return fmt.Errorf("fingerprint_of %q non valido (certificate, public-key)", tronca(o.ImprontaDi, 20))
	}
	o.SNI = strings.TrimSuffix(strings.TrimSpace(o.SNI), ".")
	if o.SNI != "" && !hostValido(strings.ToLower(o.SNI)) {
		return fmt.Errorf("sni non valido: %q", tronca(o.SNI, 80))
	}
	o.host, o.porta, o.asset = host, porta, host
	o.descr = "il certificato di " + net.JoinHostPort(host, strconv.Itoa(porta))
	if o.ImprontaDi == "public-key" {
		o.descr = "la chiave pubblica di " + net.JoinHostPort(host, strconv.Itoa(porta))
	}
	o.chiave = "tls/" + net.JoinHostPort(host, strconv.Itoa(porta))
	if o.ImprontaDi == "public-key" {
		o.chiave += "/public-key"
	}
	return nil
}

// osservaTLS fa l'handshake e calcola l'impronta del certificato foglia o
// della sua chiave pubblica. La catena non si verifica (lo fa tls-check): si
// guarda solo se il certificato e' cambiato, e nessun dato viene inviato.
func osservaTLS(ctx context.Context, o *oggetto, timeout time.Duration) osservazione {
	sni := o.SNI
	if sni == "" {
		if _, err := netip.ParseAddr(o.host); err != nil {
			sni = o.host
		}
	}
	cfg := &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10} //nolint:gosec // si legge solo il certificato
	conn, err := netguard.Dialer(timeout).DialTLSContext(ctx, "tcp", net.JoinHostPort(o.host, strconv.Itoa(o.porta)), cfg)
	if err != nil {
		return osservazione{err: err}
	}
	defer conn.Close()
	stato := conn.ConnectionState()
	if len(stato.PeerCertificates) == 0 {
		return osservazione{err: errors.New("il server non ha presentato un certificato")}
	}
	c := stato.PeerCertificates[0]
	dati := c.Raw
	if o.ImprontaDi == "public-key" {
		dati = c.RawSubjectPublicKeyInfo
	}
	somma := sha256.Sum256(dati)
	return osservazione{impronta: hex.EncodeToString(somma[:]), dettagli: descriviCertificato(c, o.ImprontaDi)}
}

func descriviCertificato(c *x509.Certificate, di string) map[string]any {
	nomi := c.DNSNames
	if len(nomi) > maxNomi {
		nomi = nomi[:maxNomi]
	}
	certificato := sha256.Sum256(c.Raw)
	return map[string]any{
		"fingerprint_of":     di,
		"subject":            tronca(c.Subject.CommonName, 200),
		"issuer":             tronca(c.Issuer.CommonName, 200),
		"serial":             tronca(c.SerialNumber.Text(16), 80),
		"not_after":          c.NotAfter.UTC().Format(time.RFC3339),
		"dns_names":          nomi,
		"certificate_sha256": hex.EncodeToString(certificato[:]),
	}
}
