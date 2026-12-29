package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

// NormalizzaURL valida la URL e la riduce a schema, host e percorso:
// credenziali, query e frammento si scartano. Gli errori citano al massimo
// schema e host.
func NormalizzaURL(grezza string) (*url.URL, error) {
	if len(grezza) > maxLunghezzaURL {
		return nil, fmt.Errorf("URL oltre %d caratteri", maxLunghezzaURL)
	}
	if !strings.Contains(grezza, "://") {
		grezza = "https://" + grezza
	}
	u, err := url.Parse(grezza)
	if err != nil {
		return nil, fmt.Errorf("URL non valida: %s", netguard.Oscura(grezza))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("schema %q non ammesso: solo http e https", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("URL senza host: %s", netguard.Oscura(grezza))
	}
	out := &url.URL{Scheme: u.Scheme, Host: strings.ToLower(u.Host), Path: u.Path, RawPath: u.RawPath}
	if out.Path == "" {
		out.Path = "/"
	}
	return out, nil
}

// Origine e' l'asset dei finding: schema://host[:porta].
func Origine(u *url.URL) string { return u.Scheme + "://" + strings.ToLower(u.Host) }

// Pulita riduce una URL a schema, host e percorso.
func Pulita(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	return u.Scheme + "://" + strings.ToLower(u.Host) + p
}

func nuovoClient(base *url.URL, o opzioni) *http.Client {
	tr := netguard.Transport()
	tr.TLSClientConfig = &tls.Config{RootCAs: radiciTLS, InsecureSkipVerify: o.Insicuro} //nolint:gosec // scelta esplicita dell'utente
	tr.MaxResponseHeaderBytes = maxHeader
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Solo sullo stesso host: un redirect altrove e' un altro sito.
			// Un POST rediretto diventerebbe un GET: non si segue.
			if len(via) > maxRedirect || via[0].Method != http.MethodGet || !strings.EqualFold(req.URL.Hostname(), base.Hostname()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}
