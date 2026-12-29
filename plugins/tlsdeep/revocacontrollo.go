package main

// Il controllo di revoca vero e proprio: CRL prima, OCSP (pinzato o dal
// responder) in mancanza, piu' la lettura del certificato dal server.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha1" //nolint:gosec // SSLBL indicizza i certificati per SHA-1
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"

	"go-va-continous-scanner/plugins/enrich"
)

// ControllaRevoca verifica il certificato foglia. err non nil vuol dire
// controllo non fatto (CRL o OCSP irraggiungibili): l'esito non e'
// affidabile.
func ControllaRevoca(ctx context.Context, catena []*x509.Certificate, staple []byte, cache *cacheCRL, adesso time.Time) (EsitoRevoca, error) {
	foglia := catena[0]
	somma := sha1.Sum(foglia.Raw) //nolint:gosec // impronta, non firma
	e := EsitoRevoca{
		Seriale: foglia.SerialNumber.Text(16), Emittente: tronca(foglia.Issuer.String(), 200),
		ImprontaSHA1: hex.EncodeToString(somma[:]), OCSPinAIA: len(foglia.OCSPServer) > 0, Pinzata: len(staple) > 0,
	}
	var emittente *x509.Certificate
	for _, c := range catena[1:] {
		if bytes.Equal(c.RawSubject, foglia.RawIssuer) {
			emittente = c
			break
		}
	}

	var crl []string
	for _, p := range foglia.CRLDistributionPoints {
		if u, ok := urlRevoca(p); ok {
			crl = append(crl, u)
		}
	}
	if len(crl) > 0 {
		var ultimo error
		for _, u := range crl[:min(len(crl), 2)] {
			l, err := cache.prendi(ctx, u)
			if err != nil {
				ultimo = err
				continue
			}
			e.Metodo, e.Fonte = "crl", senzaQuery(u)
			if emittente != nil {
				if err := l.CheckSignatureFrom(emittente); err != nil {
					// Una CRL con firma sbagliata non dice nulla: meglio
					// l'altro punto di distribuzione, o niente.
					ultimo = fmt.Errorf("firma della CRL non valida")
					continue
				}
			} else {
				e.FirmaNonVer = true
				e.Avviso = "emittente non inviato dal server: firma della CRL non verificata"
			}
			if !l.NextUpdate.IsZero() && adesso.After(l.NextUpdate) {
				e.CRLScaduta = true
			}
			e.Stato = revocaOK
			for _, r := range l.RevokedCertificateEntries {
				if r.SerialNumber != nil && r.SerialNumber.Cmp(foglia.SerialNumber) == 0 {
					e.Stato, e.RevocatoIl, e.Motivo = revocaRevocato, r.RevocationTime, r.ReasonCode
					break
				}
			}
			return e, nil
		}
		if ultimo != nil && len(foglia.OCSPServer) == 0 {
			return e, ultimo
		}
	}

	// Nessuna CRL (o nessuna CRL usabile): OCSP pinzato, poi il responder.
	if emittente == nil {
		if len(foglia.OCSPServer) == 0 && len(crl) == 0 {
			e.Stato = revocaNessunaInfo
			return e, nil
		}
		return e, errors.New("emittente non inviato dal server: OCSP non verificabile")
	}
	if len(staple) > 0 {
		if r, err := ocsp.ParseResponseForCert(staple, foglia, emittente); err == nil {
			e.Metodo = "ocsp-stapled"
			applicaOCSP(&e, r)
			return e, nil
		}
	}
	if len(foglia.OCSPServer) == 0 {
		e.Stato = revocaNessunaInfo
		return e, nil
	}
	u, ok := urlRevoca(foglia.OCSPServer[0])
	if !ok {
		e.Stato = revocaNessunaInfo
		return e, nil
	}
	r, err := chiediOCSP(ctx, u, foglia, emittente)
	if err != nil {
		return e, err
	}
	e.Metodo, e.Fonte = "ocsp", senzaQuery(u)
	applicaOCSP(&e, r)
	return e, nil
}

func applicaOCSP(e *EsitoRevoca, r *ocsp.Response) {
	switch r.Status {
	case ocsp.Good:
		e.Stato = revocaOK
	case ocsp.Revoked:
		e.Stato, e.RevocatoIl, e.Motivo = revocaRevocato, r.RevokedAt, r.RevocationReason
	default:
		e.Stato = revocaSconosciuto
	}
}

func chiediOCSP(ctx context.Context, u string, foglia, emittente *x509.Certificate) (*ocsp.Response, error) {
	q, err := ocsp.CreateRequest(foglia, emittente, &ocsp.RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		return nil, fmt.Errorf("richiesta OCSP non costruita")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(q))
	if err != nil {
		return nil, fmt.Errorf("URL OCSP non valida")
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	req.Header.Set("User-Agent", userAgent)
	corpo, _, err := enrich.Leggi(clientHTTP(), req, maxOCSP)
	if err != nil {
		return nil, fmt.Errorf("OCSP senza risposta: %s", enrich.Tronca(err.Error(), 200))
	}
	r, err := ocsp.ParseResponseForCert(corpo, foglia, emittente)
	if err != nil {
		return nil, fmt.Errorf("risposta OCSP non valida: %s", enrich.Tronca(err.Error(), 120))
	}
	return r, nil
}

// improntaSHA1 e' lo SHA-1 del certificato in DER, come lo indicizza SSLBL.
func improntaSHA1(c *x509.Certificate) string {
	h := sha1.Sum(c.Raw) //nolint:gosec // impronta, non firma
	return hex.EncodeToString(h[:])
}

func senzaQuery(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		return u[:i]
	}
	return u
}

// certificatoDi fa un handshake completo con crypto/tls (senza verificare la
// catena: la si legge e basta) e ritorna la catena e l'eventuale risposta
// OCSP pinzata. Accetta anche TLS 1.0 e le suite insicure che Go conosce:
// serve il certificato, non la sicurezza della connessione.
func certificatoDi(c net.Conn, sni string, timeout time.Duration) ([]*x509.Certificate, []byte, error) {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	cfg := &tls.Config{
		ServerName: sni, InsecureSkipVerify: true, //nolint:gosec // la catena si esamina, non si usa
		MinVersion: tls.VersionTLS10, CipherSuites: ids,
	}
	tc := tls.Client(c, cfg)
	_ = tc.SetDeadline(time.Now().Add(timeout))
	if err := tc.Handshake(); err != nil {
		return nil, nil, err
	}
	st := tc.ConnectionState()
	_ = tc.Close()
	if len(st.PeerCertificates) == 0 {
		return nil, nil, errors.New("nessun certificato")
	}
	return st.PeerCertificates, st.OCSPResponse, nil
}
