package main

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/xform"
)

type config struct {
	// URL di base. Senza schema si assume https. Vuoto = dal dato in ingresso.
	URL string `json:"url"`
	// URLPath estrae la URL da un oggetto in ingresso.
	URLPath string `json:"url_path"`
	// Checks limita i controlli a questi percorsi (le Key dei finding).
	// Vuoto = tutti.
	Checks []string `json:"checks"`
	// Concurrency: richieste in parallelo. Default 4, massimo 10.
	Concurrency int `json:"concurrency"`
	// TimeoutMs limita l'intera esecuzione. Default 60000, massimo 120000.
	TimeoutMs int `json:"timeout_ms"`
	// DelayMs e' la pausa di ogni worker fra una richiesta e l'altra.
	// Massimo 10000.
	DelayMs int `json:"delay_ms"`
	// TLSNonVerificato accetta certificati non validi.
	TLSNonVerificato bool `json:"insecure_tls"`
	// EmettiRisposte accende la porta responses: le risposte scaricate dai
	// controlli, nella stessa forma di web-crawl, da passare a detect.
	EmettiRisposte bool `json:"emit_responses"`
}

const (
	kindEsposizione = "http-exposure"

	parallelismoDefault = 4
	parallelismoMassimo = 10
	timeoutDefault      = 60 * time.Second
	timeoutMassimo      = 2 * time.Minute
	// timeoutRichiesta e' il tetto di ogni singola richiesta.
	timeoutRichiesta = 15 * time.Second
	pausaMassimaMs   = 10000
	maxLunghezzaURL  = 4096
	maxCheck         = 64

	// maxCorpo e' quanto di ogni risposta si legge.
	maxCorpo  = 64 << 10
	maxHeader = 64 << 10
)

// radiciTLS sono le radici per la verifica dei certificati: nil = quelle di
// sistema. I test vi mettono il certificato di httptest.
var radiciTLS *x509.CertPool

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if len(raw) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.Concurrency == 0 {
		cfg.Concurrency = parallelismoDefault
	}
	if cfg.Concurrency < 1 || cfg.Concurrency > parallelismoMassimo {
		return cfg, fmt.Errorf("concurrency %d fuori scala (1-%d)", cfg.Concurrency, parallelismoMassimo)
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	if cfg.DelayMs < 0 || cfg.DelayMs > pausaMassimaMs {
		return cfg, fmt.Errorf("delay_ms %d fuori scala (0-%d)", cfg.DelayMs, pausaMassimaMs)
	}
	if len(cfg.Checks) > maxCheck {
		return cfg, fmt.Errorf("checks: al massimo %d voci", maxCheck)
	}
	return cfg, nil
}

// scegliControlli ritorna i controlli richiesti, nell'ordine della lista
// interna. Un percorso sconosciuto e' un errore: un refuso non deve far
// saltare un controllo in silenzio.
func scegliControlli(richiesti []string) ([]Controllo, error) {
	if len(richiesti) == 0 {
		return Catalogo, nil
	}
	voluti := map[string]bool{}
	for _, r := range richiesti {
		r = strings.TrimSpace(r)
		if !strings.HasPrefix(r, "/") {
			r = "/" + r
		}
		if _, ok := indiceCatalogo[r]; !ok {
			return nil, fmt.Errorf("controllo %q sconosciuto: ammessi %s", tronca(r, 80), strings.Join(percorsiCatalogo(), ", "))
		}
		voluti[r] = true
	}
	var out []Controllo
	for _, c := range Catalogo {
		if voluti[c.Percorso] {
			out = append(out, c)
		}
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
