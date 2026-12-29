package main

import (
	"fmt"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

// NormalizzaURL valida la URL e, se manca lo schema, assume https. Gli errori
// citano al massimo schema e host.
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
	// Credenziali nella URL (user:pass@) il client HTTP le manderebbe come
	// autenticazione Basic: chi scrive il workflow non deve poter far partire
	// una password verso un host qualunque. Si scartano, come in http-exposure.
	u.User = nil
	return u, nil
}

// Pulita riduce una URL a schema, host e percorso: e' la forma che si puo'
// mostrare e usare come asset senza esporre credenziali, query e frammento.
func Pulita(u *url.URL) string {
	if u == nil {
		return ""
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	return u.Scheme + "://" + u.Host + p
}
