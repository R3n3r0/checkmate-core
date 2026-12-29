package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/findingkit"
)

const (
	larghezzaDefault = 1280
	altezzaDefault   = 800
	minLarghezza     = 320
	maxLarghezza     = 1920
	minAltezza       = 240
	maxAltezza       = 1600
	// maxAltezzaPagina limita la pagina intera (full_page).
	maxAltezzaPagina = 6000
	qualitaDefault   = 60
	attesaDefault    = 1000
	attesaMassima    = 10000
	paginaDefault    = 20000
	paginaMassima    = 60000
	urlDefault       = 10
	urlMassime       = 50
	richiesteDefault = 300
	richiesteMassime = 2000
	timeoutDefault   = 5 * time.Minute
	timeoutMassimo   = 9 * time.Minute
	maxLungURL       = 2048
	// maxImmagine e maxTotale limitano i byte delle immagini (prima del
	// base64): il messaggio verso l'host e' al massimo 32 MiB.
	maxImmagine = 3 << 20
	maxTotale   = 12 << 20
	// minMemoriaMB e' il RLIMIT_DATA sotto cui Chromium non parte.
	minMemoriaMB = 1536
	maxTitolo    = 200
	maxAuthProxy = 3
)

// memoriaMB e' sostituibile nei test.
var memoriaMB = limiteMemoriaMB

type config struct {
	URLs        []string `json:"urls"`
	URLPath     string   `json:"url_path"`
	Width       int      `json:"width"`
	Height      int      `json:"height"`
	FullPage    bool     `json:"full_page"`
	Format      string   `json:"format"`
	Quality     int      `json:"quality"`
	WaitMs      *int     `json:"wait_ms"`
	PageTimeout int      `json:"page_timeout_ms"`
	JavaScript  *bool    `json:"javascript"`
	IgnoreTLS   bool     `json:"ignore_tls_errors"`
	MaxURLs     int      `json:"max_urls"`
	MaxRequests int      `json:"max_requests"`
	TimeoutMs   int      `json:"timeout_ms"`
}

type opzioni struct {
	urls         []string
	urlPath      string
	larghezza    int
	altezza      int
	intera       bool
	formato      string
	qualita      int
	attesa       time.Duration
	perPagina    time.Duration
	js           bool
	ignoraTLS    bool
	maxURL       int
	maxRichieste int
	timeout      time.Duration
}

func intervallo(nome string, v, def, min, max int) (int, error) {
	if v == 0 {
		return def, nil
	}
	if v < min || v > max {
		return 0, fmt.Errorf("%s %d fuori scala (%d-%d)", nome, v, min, max)
	}
	return v, nil
}

func leggiConfig(raw json.RawMessage) (opzioni, error) {
	var cfg config
	o := opzioni{js: true}
	if err := findingkit.LeggiConfig(raw, &cfg); err != nil {
		return o, err
	}
	if len(cfg.URLs) > urlMassime {
		return o, fmt.Errorf("urls: al massimo %d", urlMassime)
	}
	o.urls = cfg.URLs
	o.urlPath = strings.TrimSpace(cfg.URLPath)
	var err error
	if o.larghezza, err = intervallo("width", cfg.Width, larghezzaDefault, minLarghezza, maxLarghezza); err != nil {
		return o, err
	}
	if o.altezza, err = intervallo("height", cfg.Height, altezzaDefault, minAltezza, maxAltezza); err != nil {
		return o, err
	}
	o.intera = cfg.FullPage
	switch f := strings.ToLower(strings.TrimSpace(cfg.Format)); f {
	case "", "jpeg":
		o.formato = "jpeg"
	case "png":
		o.formato = "png"
	default:
		return o, fmt.Errorf("format %q non valido (jpeg, png)", tronca(cfg.Format, 20))
	}
	if o.qualita, err = intervallo("quality", cfg.Quality, qualitaDefault, 10, 95); err != nil {
		return o, err
	}
	// wait_ms 0 e' un valore valido (nessuna attesa): il default vale solo
	// se il campo manca.
	o.attesa = attesaDefault * time.Millisecond
	if cfg.WaitMs != nil {
		if *cfg.WaitMs < 0 || *cfg.WaitMs > attesaMassima {
			return o, fmt.Errorf("wait_ms %d fuori scala (0-%d)", *cfg.WaitMs, attesaMassima)
		}
		o.attesa = time.Duration(*cfg.WaitMs) * time.Millisecond
	}
	ms, err := intervallo("page_timeout_ms", cfg.PageTimeout, paginaDefault, 1000, paginaMassima)
	if err != nil {
		return o, err
	}
	o.perPagina = time.Duration(ms) * time.Millisecond
	if cfg.JavaScript != nil {
		o.js = *cfg.JavaScript
	}
	o.ignoraTLS = cfg.IgnoreTLS
	if o.maxURL, err = intervallo("max_urls", cfg.MaxURLs, urlDefault, 1, urlMassime); err != nil {
		return o, err
	}
	if o.maxRichieste, err = intervallo("max_requests", cfg.MaxRequests, richiesteDefault, 1, richiesteMassime); err != nil {
		return o, err
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return o, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	o.timeout = timeoutDefault
	if cfg.TimeoutMs > 0 {
		o.timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	return o, nil
}
