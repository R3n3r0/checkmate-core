package main

import (
	"fmt"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

func risolviURL(cfg config, dati map[string]any) (string, error) {
	if u := strings.TrimSpace(cfg.URL); u != "" {
		return u, nil
	}
	v, ok := xform.SoloValore(dati, "url")
	if !ok {
		return "", fmt.Errorf("URL mancante: indicala in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.URLPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", tronca(p, 60))
		}
		v = got
	}
	if _, ok := v.(string); !ok {
		return "", fmt.Errorf("la URL in ingresso non e' una stringa: indica url_path")
	}
	u := strings.TrimSpace(xform.ToString(v))
	if u == "" {
		return "", fmt.Errorf("URL vuota nel dato in ingresso")
	}
	return u, nil
}

// NormalizzaURL valida la URL di partenza: solo http e https, credenziali e
// frammento scartati, query scartata salvo keep_query. Gli errori citano al
// massimo schema e host.
func NormalizzaURL(grezza string, query bool) (*url.URL, error) {
	grezza = strings.TrimSpace(grezza)
	if grezza == "" || len(grezza) > maxLunghezzaURL {
		return nil, fmt.Errorf("URL vuota o oltre %d caratteri", maxLunghezzaURL)
	}
	if !strings.Contains(grezza, "://") {
		grezza = "https://" + grezza
	}
	u, err := url.Parse(grezza)
	if err != nil {
		return nil, fmt.Errorf("URL non valida: %s", netguard.Oscura(grezza))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("schema %q non ammesso: solo http e https", tronca(u.Scheme, 20))
	}
	if u.Hostname() == "" || strings.ContainsAny(u.Host, " \t\r\n") {
		return nil, fmt.Errorf("URL senza host valido: %s", netguard.Oscura(grezza))
	}
	out := &url.URL{Scheme: u.Scheme, Host: strings.ToLower(u.Host), Path: u.Path, RawPath: u.RawPath}
	if out.Path == "" {
		out.Path = "/"
	}
	if query {
		out.RawQuery = u.RawQuery
	}
	return out, nil
}
