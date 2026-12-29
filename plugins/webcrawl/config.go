package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type config struct {
	// URL di partenza. Senza schema si assume https. Vuoto = dal dato in
	// ingresso.
	URL string `json:"url"`
	// URLPath estrae la URL da un oggetto in ingresso.
	URLPath string `json:"url_path"`
	// MaxPagine e' il numero massimo di pagine scaricate. Default 100.
	MaxPagine int `json:"max_pages"`
	// MaxProfondita conta i salti di link dalla URL di partenza. Default 3;
	// 0 vuol dire solo la pagina di partenza, per questo e'
	// un puntatore.
	MaxProfondita *int `json:"max_depth"`
	// PerModello e' il numero massimo di URL visitate per modello di percorso
	// (/prodotti/{id}). Default 50, da 1 a 200.
	PerModello int `json:"per_template"`
	// Robots: rispetta Disallow di robots.txt (default true). I percorsi di
	// robots.txt finiscono comunque negli endpoint.
	Robots *bool `json:"respect_robots"`
	// Sitemap: legge sitemap.xml e quelle dichiarate in robots.txt (default
	// true).
	Sitemap *bool `json:"sitemap"`
	// Wayback chiede le URL archiviate a Wayback Machine (default false).
	Wayback bool `json:"wayback"`
	// WaybackLimite e' il numero massimo di URL lette da Wayback. Default 500.
	WaybackLimite int `json:"wayback_limit"`
	// Escludi sono espressioni regolari RE2 sul percorso: le URL che
	// corrispondono non vengono visitate.
	Escludi []string `json:"exclude"`
	// MantieniQuery conserva la query nelle URL visitate e in uscita.
	MantieniQuery bool `json:"keep_query"`
	// Itera: un giro dei nodi a valle per pagina sulla porta page (default
	// true). Spento, i nodi a valle ricevono le liste intere.
	Itera *bool `json:"iterate"`
	// PausaMs fra una richiesta e l'altra allo stesso host. Default 200.
	PausaMs *int `json:"delay_ms"`
	// TimeoutMs dell'intera visita. Default 120000, massimo 540000.
	TimeoutMs int `json:"timeout_ms"`
	// TLSNonVerificato accetta certificati non validi.
	TLSNonVerificato bool `json:"insecure_tls"`
	// EmettiRisposte accende la porta responses: le risposte catturate (status,
	// header, corpo troncato) delle pagine visitate, per i plugin che le
	// analizzano senza rifare la richiesta. Spento di default.
	EmettiRisposte bool `json:"emit_responses"`
	// MaxRisposte limita quante risposte emettere. Default 50.
	MaxRisposte int `json:"max_responses"`
}

// opzioni e' la config validata, con i default applicati.
type opzioni struct {
	Base           *url.URL
	MaxPagine      int
	MaxProfondita  int
	PerModello     int
	Robots         bool
	Sitemap        bool
	Wayback        bool
	WaybackLimite  int
	Escludi        []*regexp.Regexp
	MantieniQuery  bool
	Itera          bool
	Pausa          time.Duration
	Timeout        time.Duration
	Insicuro       bool
	EmettiRisposte bool
	MaxRisposte    int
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

// valida controlla i limiti e applica i default. La URL si valida a parte,
// perche' puo' arrivare dal nodo a monte.
func valida(cfg config) (opzioni, error) {
	o := opzioni{
		MaxPagine: pagineDefault, MaxProfondita: profonditaDefault, PerModello: perModelloDefault,
		Robots: cfg.Robots == nil || *cfg.Robots, Sitemap: cfg.Sitemap == nil || *cfg.Sitemap,
		Wayback: cfg.Wayback, WaybackLimite: waybackDefault, MantieniQuery: cfg.MantieniQuery,
		Itera: cfg.Itera == nil || *cfg.Itera, Pausa: pausaDefaultMs * time.Millisecond,
		Timeout: timeoutDefault, Insicuro: cfg.TLSNonVerificato,
		EmettiRisposte: cfg.EmettiRisposte, MaxRisposte: risposteDefault,
	}
	if cfg.MaxPagine != 0 {
		if cfg.MaxPagine < 1 || cfg.MaxPagine > maxPagine {
			return o, fmt.Errorf("max_pages %d fuori scala (1-%d)", cfg.MaxPagine, maxPagine)
		}
		o.MaxPagine = cfg.MaxPagine
	}
	if cfg.MaxProfondita != nil {
		if *cfg.MaxProfondita < 0 || *cfg.MaxProfondita > maxProfondita {
			return o, fmt.Errorf("max_depth %d fuori scala (0-%d)", *cfg.MaxProfondita, maxProfondita)
		}
		o.MaxProfondita = *cfg.MaxProfondita
	}
	if cfg.PerModello != 0 {
		if cfg.PerModello < 1 || cfg.PerModello > maxPerModello {
			return o, fmt.Errorf("per_template %d fuori scala (1-%d)", cfg.PerModello, maxPerModello)
		}
		o.PerModello = cfg.PerModello
	}
	if cfg.WaybackLimite != 0 {
		if cfg.WaybackLimite < 1 || cfg.WaybackLimite > maxWayback {
			return o, fmt.Errorf("wayback_limit %d fuori scala (1-%d)", cfg.WaybackLimite, maxWayback)
		}
		o.WaybackLimite = cfg.WaybackLimite
	}
	if len(cfg.Escludi) > maxEsclusioni {
		return o, fmt.Errorf("exclude: al massimo %d espressioni", maxEsclusioni)
	}
	for i, e := range cfg.Escludi {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if len(e) > maxLunghezzaRegex {
			return o, fmt.Errorf("exclude[%d]: espressione oltre %d caratteri", i, maxLunghezzaRegex)
		}
		re, err := regexp.Compile(e)
		if err != nil {
			return o, fmt.Errorf("exclude[%d]: espressione non valida: %v", i, err)
		}
		o.Escludi = append(o.Escludi, re)
	}
	if cfg.PausaMs != nil {
		if *cfg.PausaMs < 0 || *cfg.PausaMs > maxPausaMs {
			return o, fmt.Errorf("delay_ms %d fuori scala (0-%d)", *cfg.PausaMs, maxPausaMs)
		}
		o.Pausa = time.Duration(*cfg.PausaMs) * time.Millisecond
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return o, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	if cfg.TimeoutMs > 0 {
		o.Timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	if cfg.MaxRisposte != 0 {
		if cfg.MaxRisposte < 1 || cfg.MaxRisposte > maxRisposte {
			return o, fmt.Errorf("max_responses %d fuori scala (1-%d)", cfg.MaxRisposte, maxRisposte)
		}
		o.MaxRisposte = cfg.MaxRisposte
	}
	return o, nil
}
