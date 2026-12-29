package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

// richiesta fa una GET / verso ip con SNI e Host del nome. Nessun redirect
// seguito, nessuna credenziale, nessun cookie.
func (e *esame) richiesta(ctx context.Context, nome string, ip netip.Addr) (*Risposta, error) {
	ctx, cancel := context.WithTimeout(ctx, e.o.TimeoutRich)
	defer cancel()
	dest := netip.AddrPortFrom(ip, uint16(e.o.Porta)).String()
	tr := netguard.Transport()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dial(ctx, network, dest, e.o.TimeoutRich)
	}
	tr.TLSClientConfig = &tls.Config{ServerName: nome, InsecureSkipVerify: true} //nolint:gosec // il certificato si confronta a mano
	tr.MaxResponseHeaderBytes = maxHeader
	tr.DisableKeepAlives = true
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	u := url.URL{Scheme: e.o.Schema, Host: nome, Path: "/"}
	if !(e.o.Schema == "https" && e.o.Porta == 443) && !(e.o.Schema == "http" && e.o.Porta == 80) {
		u.Host = net.JoinHostPort(nome, strconv.Itoa(e.o.Porta))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("richiesta non valida")
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	corpo, err := io.ReadAll(io.LimitReader(resp.Body, maxCorpo))
	if err != nil {
		return nil, err
	}
	r := &Risposta{Status: resp.StatusCode, Server: tronca(resp.Header.Get("Server"), 100), header: resp.Header, Lungh: len(corpo)}
	if m := reTitolo.FindSubmatch(corpo); m != nil {
		r.Titolo = tronca(strings.TrimSpace(reSpazi.ReplaceAllString(html.UnescapeString(string(m[1])), " ")), 200)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		if lu, err := url.Parse(loc); err == nil {
			// Solo schema, host e path: la query puo' portare token.
			r.Location = tronca((&url.URL{Scheme: lu.Scheme, Host: lu.Host, Path: lu.Path}).String(), 300)
		}
	}
	if norm := normalizza(corpo); len(norm) >= minCorpoNorm {
		h := sha256.Sum256([]byte(norm))
		r.Impronta = hex.EncodeToString(h[:16])
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		r.cert = resp.TLS.PeerCertificates[0]
		h := sha256.Sum256(r.cert.RawSubjectPublicKeyInfo)
		r.SPKI = hex.EncodeToString(h[:])
	}
	return r, nil
}

// normalizza toglie dal body cio' che cambia a ogni richiesta (numeri,
// token, nonce, spazi), cosi' che due risposte della stessa applicazione
// abbiano la stessa impronta.
func normalizza(b []byte) string {
	s := strings.ToLower(string(b))
	s = reToken.ReplaceAllString(s, "")
	s = reCifre.ReplaceAllString(s, "")
	return reSpazi.ReplaceAllString(s, "")
}

func (e *esame) provaOrigine(ctx context.Context, n *esitoNome, ip netip.Addr, eo *esitoOrigine) {
	r, err := e.richiesta(ctx, n.Host, ip)
	if err != nil {
		eo.Errore = pulisci(err)
		eo.Esito = "unreachable"
		if strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "handshake") {
			eo.Esito = "tls-error"
		}
		return
	}
	b := n.Edge0
	eo.Status = r.Status
	eo.CorpoUguale = r.Impronta != "" && r.Impronta == b.Impronta
	eo.TitoloUguale = r.Titolo != "" && r.Titolo == b.Titolo
	eo.LocUguale = r.Location != "" && r.Location == b.Location && r.Status/100 == 3 && b.Status/100 == 3
	if r.cert != nil {
		eo.CertNome = r.cert.VerifyHostname(n.Host) == nil
		eo.SPKIUguale = r.SPKI != "" && r.SPKI == b.SPKI
	}
	stessaApp := eo.CorpoUguale
	if e.o.Schema == "https" && (eo.CertNome || eo.SPKIUguale) && (eo.TitoloUguale || eo.LocUguale) {
		stessaApp = true
	}
	if r.Status >= 500 {
		stessaApp = false
	}
	eo.Esito = "different"
	if stessaApp {
		eo.Esito = "bypass"
	}
}
