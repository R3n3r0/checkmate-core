package main

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/httpcore"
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

func nuovoClient(o opzioni) *httpcore.Client {
	// Si resta sullo stesso host (http -> https ammesso): un redirect altrove
	// e' un altro sito, che la config non nomina. Senza Segui ci si ferma alla
	// prima risposta.
	redirect := httpcore.RedirectNessuno
	if o.Segui {
		redirect = httpcore.RedirectStessoHost
	}
	return httpcore.New(httpcore.Options{
		RootCAs:        radiciTLS,
		InsecureTLS:    o.Insicuro,
		MaxHeaderBytes: maxHeader,
		UserAgent:      userAgent,
		RequestTimeout: timeoutRichiesta,
		Redirect:       redirect,
		MaxRedirect:    maxRedirect,
	})
}

// hostPorta ritorna host e porta (esplicita o quella dello schema).
func hostPorta(u *url.URL) (string, int) {
	h := u.Hostname()
	if p := u.Port(); p != "" {
		n, _ := strconv.Atoi(p)
		return h, n
	}
	if u.Scheme == "http" {
		return h, 80
	}
	return h, 443
}
