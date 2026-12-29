package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if len(raw) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	if cfg.DelayMs < 0 || cfg.DelayMs > pausaMassimaMs {
		return cfg, fmt.Errorf("delay_ms %d fuori scala (0-%d)", cfg.DelayMs, pausaMassimaMs)
	}
	if len(cfg.Checks) > len(gruppi) {
		return cfg, fmt.Errorf("checks: al massimo %d voci", len(gruppi))
	}
	return cfg, nil
}

// scegliGruppi ritorna l'insieme dei gruppi richiesti. Un nome sconosciuto e'
// un errore: un refuso non deve far saltare un controllo in silenzio.
func scegliGruppi(richiesti []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(richiesti) == 0 {
		for _, g := range gruppi {
			out[g] = true
		}
		return out, nil
	}
	for _, r := range richiesti {
		r = strings.ToLower(strings.TrimSpace(r))
		ok := false
		for _, g := range gruppi {
			if r == g {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("controllo %q sconosciuto: ammessi %s", tronca(r, 80), strings.Join(gruppi, ", "))
		}
		out[r] = true
	}
	return out, nil
}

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

// NormalizzaURL valida la URL e la riduce a schema, host e path: credenziali,
// query e frammento si scartano. Gli errori citano al massimo schema e host.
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
