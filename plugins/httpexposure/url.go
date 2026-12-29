package main

import (
	"fmt"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

// NormalizzaURL valida la URL di base e la riduce a schema, host e path:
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
	return &url.URL{Scheme: u.Scheme, Host: u.Host, Path: strings.TrimRight(u.Path, "/")}, nil
}

// Asset e' la base senza credenziali ne' query, senza la barra finale.
func Asset(base *url.URL) string {
	return base.Scheme + "://" + base.Host + strings.TrimRight(base.EscapedPath(), "/")
}
