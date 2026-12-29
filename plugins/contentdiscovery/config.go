package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

type config struct {
	// URL di base. Senza schema si assume https. Vuoto = dal dato in ingresso.
	URL string `json:"url"`
	// URLPath estrae la URL da un oggetto in ingresso.
	URLPath string `json:"url_path"`
	// Wordlist: "builtin" (default) il dizionario del plugin, "none" solo le
	// voci di words.
	Wordlist string `json:"wordlist"`
	// Categories limita il dizionario a queste categorie. Vuoto = tutte.
	Categories []string `json:"categories"`
	// Words sono voci in piu', relative alla directory (es. "old-admin/",
	// "export.csv"). Categoria generic.
	Words []string `json:"words"`
	// Extensions si aggiungono alle voci senza estensione (es. "php", "bak").
	Extensions []string `json:"extensions"`
	// RecursionDepth: quanti livelli di directory trovate esplorare. 0 =
	// solo la base.
	RecursionDepth int `json:"recursion_depth"`
	// RateLimit sono le richieste al secondo, in totale. Default 10.
	RateLimit int `json:"rate_limit"`
	// Concurrency: richieste in parallelo. Default 4.
	Concurrency int `json:"concurrency"`
	// MaxRequests e' il tetto delle richieste, baseline comprese.
	MaxRequests int `json:"max_requests"`
	// Exclude sono prefissi di path da non provare (es. "/logout").
	Exclude []string `json:"exclude"`
	// TimeoutMs limita l'intera esecuzione.
	TimeoutMs int `json:"timeout_ms"`
	// TLSNonVerificato accetta certificati non validi.
	TLSNonVerificato bool `json:"insecure_tls"`
}

const (
	kindScoperta = "content-discovery"

	rateDefault         = 10
	rateMassimo         = 100
	parallelismoDefault = 4
	parallelismoMassimo = 16
	richiesteDefault    = 3000
	richiesteMassime    = 20000
	ricorsioneMassima   = 3
	timeoutDefault      = 5 * time.Minute
	timeoutMassimo      = 9 * time.Minute
	timeoutRichiesta    = 15 * time.Second

	maxParole       = 5000
	maxEstensioni   = 10
	maxEsclusioni   = 50
	maxLunghezzaURL = 4096
	maxVoce         = 200
	maxNoti         = 50000
	// maxDirectory e' il tetto delle directory esplorate per ricorsione.
	maxDirectory = 25
	// maxBlocchiConsecutivi: risposte di blocco (429, challenge) di fila
	// prima di fermarsi. Un WAF che blocca un solo percorso (una regola su
	// wp-config.php.bak) intervalla i blocchi con risposte normali; uno che ha
	// bloccato lo scanner risponde cosi' a tutto.
	maxBlocchiConsecutivi = 5
	// maxBloccatiElencati: i percorsi bloccati riportati nel risultato.
	maxBloccatiElencati = 50
	// maxErrori: errori di rete, dopo un ritentativo, prima di fermarsi.
	maxErrori = 10

	maxCorpo  = 64 << 10
	maxHeader = 64 << 10
)

var (
	reVoce       = regexp.MustCompile(`^[A-Za-z0-9._~!$&'()*+,;=:@%/-]+$`)
	reEstensione = regexp.MustCompile(`^[A-Za-z0-9]{1,10}$`)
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
	if cfg.Wordlist == "" {
		cfg.Wordlist = "builtin"
	}
	if cfg.Wordlist != "builtin" && cfg.Wordlist != "none" {
		return cfg, fmt.Errorf("wordlist %q non valido (builtin, none)", tronca(cfg.Wordlist, 20))
	}
	if cfg.RateLimit == 0 {
		cfg.RateLimit = rateDefault
	}
	if cfg.Concurrency == 0 {
		cfg.Concurrency = parallelismoDefault
	}
	if cfg.MaxRequests == 0 {
		cfg.MaxRequests = richiesteDefault
	}
	switch {
	case cfg.RateLimit < 1 || cfg.RateLimit > rateMassimo:
		return cfg, fmt.Errorf("rate_limit %d fuori scala (1-%d)", cfg.RateLimit, rateMassimo)
	case cfg.Concurrency < 1 || cfg.Concurrency > parallelismoMassimo:
		return cfg, fmt.Errorf("concurrency %d fuori scala (1-%d)", cfg.Concurrency, parallelismoMassimo)
	case cfg.MaxRequests < 1 || cfg.MaxRequests > richiesteMassime:
		return cfg, fmt.Errorf("max_requests %d fuori scala (1-%d)", cfg.MaxRequests, richiesteMassime)
	case cfg.RecursionDepth < 0 || cfg.RecursionDepth > ricorsioneMassima:
		return cfg, fmt.Errorf("recursion_depth %d fuori scala (0-%d)", cfg.RecursionDepth, ricorsioneMassima)
	case cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo:
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	case len(cfg.Words) > maxParole:
		return cfg, fmt.Errorf("words: al massimo %d voci", maxParole)
	case len(cfg.Extensions) > maxEstensioni:
		return cfg, fmt.Errorf("extensions: al massimo %d", maxEstensioni)
	case len(cfg.Exclude) > maxEsclusioni:
		return cfg, fmt.Errorf("exclude: al massimo %d prefissi", maxEsclusioni)
	}
	for i, e := range cfg.Extensions {
		e = strings.TrimPrefix(strings.TrimSpace(e), ".")
		if !reEstensione.MatchString(e) {
			return cfg, fmt.Errorf("estensione %q non valida: solo lettere e cifre", tronca(e, 20))
		}
		cfg.Extensions[i] = e
	}
	for i, e := range cfg.Exclude {
		e = strings.TrimSpace(e)
		if !strings.HasPrefix(e, "/") || len(e) > maxVoce {
			return cfg, fmt.Errorf("exclude %q: serve un path che inizia con /", tronca(e, 40))
		}
		cfg.Exclude[i] = e
	}
	if cfg.Wordlist == "none" && len(cfg.Words) == 0 {
		return cfg, fmt.Errorf("wordlist none senza words: non c'è nulla da cercare")
	}
	return cfg, nil
}

// ValidaVoce controlla una voce del dizionario o di words: relativa, senza
// schema, senza "..", con i soli caratteri ammessi in un path.
func ValidaVoce(v string) error {
	switch {
	case v == "" || len(v) > maxVoce:
		return fmt.Errorf("voce vuota o oltre %d caratteri", maxVoce)
	case strings.HasPrefix(v, "/"):
		return fmt.Errorf("voce %q: niente barra iniziale, è relativa alla directory", tronca(v, 40))
	case !reVoce.MatchString(v) || strings.Contains(v, "//") || strings.Contains(v, "://"):
		return fmt.Errorf("voce %q: caratteri non ammessi", tronca(v, 40))
	}
	for _, seg := range strings.Split(strings.TrimSuffix(v, "/"), "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("voce %q: niente . o ..", tronca(v, 40))
		}
	}
	return nil
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
