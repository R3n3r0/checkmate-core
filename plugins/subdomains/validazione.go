package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/xform"
)

// etichetta e' una label DNS: lettere, cifre e trattini interni.
var etichetta = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// NormalizzaNome porta un nome in minuscolo senza punto finale e lo valida
// come hostname; ok=false se non lo e'.
func NormalizzaNome(s string) (string, bool) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" || len(s) > 253 {
		return "", false
	}
	for _, l := range strings.Split(s, ".") {
		if !etichetta.MatchString(l) {
			return "", false
		}
	}
	return s, true
}

// ValidaDominio e' piu' severa di NormalizzaNome: almeno due label, TLD non
// numerico (niente IP), niente wildcard.
func ValidaDominio(s string) (string, error) {
	d, ok := NormalizzaNome(s)
	if !ok {
		return "", fmt.Errorf("dominio non valido: %q", s)
	}
	parti := strings.Split(d, ".")
	if len(parti) < 2 {
		return "", fmt.Errorf("dominio non valido: %q — serve almeno un punto (es. esempio.it)", s)
	}
	tld := parti[len(parti)-1]
	if strings.Trim(tld, "0123456789") == "" {
		return "", fmt.Errorf("%q e' un indirizzo IP, non un dominio", s)
	}
	return d, nil
}

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return cfg, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.Concurrency == 0 {
		cfg.Concurrency = concorrenzaDefault
	}
	if cfg.Concurrency < 1 || cfg.Concurrency > concorrenzaMassima {
		return cfg, fmt.Errorf("concurrency %d fuori scala (1-%d)", cfg.Concurrency, concorrenzaMassima)
	}
	if cfg.MaxResults == 0 {
		cfg.MaxResults = maxRisultatiDefault
	}
	if cfg.MaxResults < 1 || cfg.MaxResults > maxRisultatiMassimo {
		return cfg, fmt.Errorf("max_results %d fuori scala (1-%d)", cfg.MaxResults, maxRisultatiMassimo)
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	return cfg, nil
}

func risolviDominio(cfg config, dati map[string]any) (string, error) {
	d := strings.TrimSpace(cfg.Domain)
	if d == "" {
		v, ok := xform.SoloValore(dati, "domain")
		if !ok {
			return "", fmt.Errorf("dominio mancante: indicalo in configurazione o collega un nodo a monte")
		}
		if p := strings.TrimSpace(cfg.DomainPath); p != "" {
			got, trovato := xform.Lookup(v, p)
			if !trovato {
				return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
			}
			v = got
		}
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("il dominio in ingresso non e' una stringa: indica domain_path")
		}
		d = s
	}
	return ValidaDominio(d)
}
