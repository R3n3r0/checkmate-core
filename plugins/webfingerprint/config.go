package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/xform"
)

type config struct {
	// URL della pagina. Senza schema si assume https. Vuoto = dal dato in
	// ingresso.
	URL string `json:"url"`
	// URLPath estrae la URL da un oggetto in ingresso.
	URLPath string `json:"url_path"`
	// SeguiRedirect: default true, solo sullo stesso host.
	SeguiRedirect *bool `json:"follow_redirects"`
	// Favicon: scarica la favicon e ne calcola l'mmh3 (default true).
	Favicon *bool `json:"favicon"`
	// MaxScript e' il numero di script dello stesso host di cui si legge
	// l'intestazione. Default 3, da 0 a 10.
	MaxScript *int `json:"max_scripts"`
	// EOL verifica la fine del supporto (default true).
	EOL *bool `json:"eol"`
	// EOLOffline usa solo la tabella embedded, senza rete.
	EOLOffline bool `json:"eol_offline"`
	// EOLTTLOre e' la durata della cache EOL. Default 24, massimo 168.
	EOLTTLOre int `json:"eol_ttl_hours"`
	// MinConfidenza scarta le tecnologie sotto questa confidenza. Default 0.
	MinConfidenza int `json:"min_confidence"`
	// TimeoutMs dell'intera esecuzione. Default 30000, massimo 120000.
	TimeoutMs int `json:"timeout_ms"`
	// TLSNonVerificato accetta certificati non validi.
	TLSNonVerificato bool `json:"insecure_tls"`
	// EmettiRisposte accende la porta responses con la pagina analizzata,
	// nella stessa forma di web-crawl, da passare a detect.
	EmettiRisposte bool `json:"emit_responses"`
}

// opzioni e' la config validata.
type opzioni struct {
	Segui          bool
	Favicon        bool
	MaxScript      int
	EOL            bool
	EOLOffline     bool
	EOLTTL         time.Duration
	MinConfidenza  int
	Timeout        time.Duration
	Insicuro       bool
	EmettiRisposte bool
}

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if t := bytes.TrimSpace(raw); len(t) > 0 && string(t) != "null" {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("config non valida: %w", err)
		}
	}
	return cfg, nil
}

func valida(cfg config) (opzioni, error) {
	o := opzioni{
		Segui: cfg.SeguiRedirect == nil || *cfg.SeguiRedirect, Favicon: cfg.Favicon == nil || *cfg.Favicon,
		MaxScript: scriptDefault, EOL: cfg.EOL == nil || *cfg.EOL, EOLOffline: cfg.EOLOffline,
		EOLTTL: ttlDefaultOre * time.Hour, Timeout: timeoutDefault, Insicuro: cfg.TLSNonVerificato,
		EmettiRisposte: cfg.EmettiRisposte,
	}
	if cfg.MaxScript != nil {
		if *cfg.MaxScript < 0 || *cfg.MaxScript > maxScript {
			return o, fmt.Errorf("max_scripts %d fuori scala (0-%d)", *cfg.MaxScript, maxScript)
		}
		o.MaxScript = *cfg.MaxScript
	}
	if cfg.EOLTTLOre != 0 {
		if cfg.EOLTTLOre < 1 || cfg.EOLTTLOre > maxTTLOre {
			return o, fmt.Errorf("eol_ttl_hours %d fuori scala (1-%d)", cfg.EOLTTLOre, maxTTLOre)
		}
		o.EOLTTL = time.Duration(cfg.EOLTTLOre) * time.Hour
	}
	if cfg.MinConfidenza < 0 || cfg.MinConfidenza > 100 {
		return o, fmt.Errorf("min_confidence %d fuori scala (0-100)", cfg.MinConfidenza)
	}
	o.MinConfidenza = cfg.MinConfidenza
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return o, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	if cfg.TimeoutMs > 0 {
		o.Timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	return o, nil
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
