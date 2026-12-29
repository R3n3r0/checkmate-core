package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

// radiciTLS sono le radici per la verifica dei certificati: nil = quelle di
// sistema. I test vi mettono il certificato di httptest.
var radiciTLS *x509.CertPool

func risolviURL(cfg config, dati map[string]any) (string, error) {
	if u := strings.TrimSpace(cfg.URL); u != "" {
		return u, nil
	}
	// Con due ingressi la tolleranza di SoloValore (l'unico dato presente)
	// prenderebbe known come URL: qui si legge solo la porta url.
	v, ok := dati["url"]
	if !ok && dati["known"] == nil {
		v, ok = xform.SoloValore(dati, "url")
	}
	if !ok {
		return "", fmt.Errorf("URL mancante: indicala in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.URLPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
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

// NormalizzaURL valida la URL di base e la riduce a schema, host e path:
// credenziali, query e frammento si scartano.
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

// leggiNoti raccoglie i path delle URL note dello stesso host: stringhe,
// oggetti con url (le pagine di web-crawl) o liste di questi. I path si
// confrontano senza barra finale.
func leggiNoti(v any, base *url.URL) (map[string]bool, error) {
	noti := map[string]bool{}
	var visita func(any) error
	visita = func(v any) error {
		switch x := v.(type) {
		case nil:
		case string:
			u, err := url.Parse(strings.TrimSpace(x))
			if err != nil || !strings.EqualFold(u.Host, base.Host) {
				return nil
			}
			if len(noti) >= maxNoti {
				return fmt.Errorf("known: oltre %d URL", maxNoti)
			}
			noti[chiaveNota(u.Path)] = true
		case map[string]any:
			if s, ok := x["url"].(string); ok {
				return visita(s)
			}
		case []any:
			for _, e := range x {
				if err := visita(e); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return noti, visita(v)
}

func chiaveNota(p string) string {
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/"
	}
	return p
}

func nuovoClient(insicuro bool) *http.Client {
	tr := netguard.Transport()
	tr.TLSClientConfig = &tls.Config{RootCAs: radiciTLS, InsecureSkipVerify: insicuro} //nolint:gosec // scelta esplicita dell'utente
	tr.MaxResponseHeaderBytes = maxHeader
	tr.MaxIdleConnsPerHost = parallelismoMassimo
	return &http.Client{
		Transport: tr,
		// I redirect non si seguono: si valutano, e /admin -> /admin/ dice
		// che admin e' una directory.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
