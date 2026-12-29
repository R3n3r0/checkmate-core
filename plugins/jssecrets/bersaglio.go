package main

import (
	"fmt"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

// obiettivo e' cosa analizzare: una pagina, o una lista di script, e il sito
// a cui appartengono.
type obiettivo struct {
	Sito   *url.URL // origine: asset dei finding e riferimento "stesso sito"
	Pagina *url.URL // nil con una lista di script
	Script []*url.URL
}

func bersaglio(cfg config, dati map[string]any, o opzioni) (obiettivo, error) {
	var b obiettivo
	var grezzi []string
	if u := strings.TrimSpace(cfg.URL); u != "" {
		grezzi = []string{u}
	} else {
		v, ok := xform.SoloValore(dati, "url")
		if !ok {
			return b, fmt.Errorf("URL mancante: indicala in configurazione o collega un nodo a monte")
		}
		if p := strings.TrimSpace(cfg.URLPath); p != "" {
			got, trovato := xform.Lookup(v, p)
			if !trovato {
				return b, fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
			}
			v = got
		}
		switch t := v.(type) {
		case string:
			grezzi = []string{t}
		case []any:
			for _, x := range t {
				if s, ok := x.(string); ok {
					grezzi = append(grezzi, s)
				} else if m, ok := x.(map[string]any); ok {
					if s, ok := m["url"].(string); ok {
						grezzi = append(grezzi, s)
					}
				}
			}
			if len(grezzi) == 0 {
				return b, fmt.Errorf("lista in ingresso senza URL")
			}
		case []string:
			grezzi = t
		default:
			return b, fmt.Errorf("dato in ingresso non riconosciuto: attesa una URL o la lista scripts di web-crawl")
		}
		if len(grezzi) > maxScriptLista {
			return b, fmt.Errorf("troppe URL in ingresso (%d, massimo %d)", len(grezzi), maxScriptLista)
		}
		if _, singola := v.(string); !singola && len(grezzi) > 0 {
			for _, g := range grezzi {
				u, err := NormalizzaURL(g)
				if err != nil {
					return b, err
				}
				b.Script = append(b.Script, u)
			}
		}
	}
	if b.Script == nil {
		u, err := NormalizzaURL(strings.TrimSpace(grezzi[0]))
		if err != nil {
			return b, err
		}
		b.Pagina = u
		b.Sito = &url.URL{Scheme: u.Scheme, Host: u.Host}
	}
	if s := strings.TrimSpace(cfg.Sito); s != "" {
		u, err := NormalizzaURL(s)
		if err != nil {
			return b, fmt.Errorf("site: %v", err)
		}
		b.Sito = &url.URL{Scheme: u.Scheme, Host: u.Host}
	}
	if b.Sito == nil {
		for _, u := range b.Script {
			if !inAllowlist(o.CDN, u.Hostname()) {
				b.Sito = &url.URL{Scheme: u.Scheme, Host: u.Host}
				break
			}
		}
		if b.Sito == nil {
			return b, fmt.Errorf("sito non determinabile: tutti gli script sono di CDN in allowlist, indica site")
		}
	}
	return b, nil
}

// NormalizzaURL valida la URL: solo http e https, credenziali e frammento
// scartati. La query si tiene (una versione ?v=3 fa parte dello script), ma
// non compare mai in uscita.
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
	u.User, u.Fragment, u.RawFragment = nil, "", ""
	u.Host = strings.ToLower(u.Host)
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

// Pulita riduce una URL a schema, host e percorso: e' la forma che si mostra.
func Pulita(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	return u.Scheme + "://" + strings.ToLower(u.Host) + p
}

func inAllowlist(l []string, host string) bool {
	host = strings.ToLower(host)
	for _, h := range l {
		if strings.HasPrefix(h, "*.") {
			if strings.HasSuffix(host, h[1:]) {
				return true
			}
		} else if host == h {
			return true
		}
	}
	return false
}

// pulisci toglie la URL dagli errori e accorcia i blocchi di netguard.
func pulisci(err error) string {
	err = netguard.SenzaURL(err)
	s := err.Error()
	if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
		return s[i:]
	}
	return tronca(s, 300)
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
