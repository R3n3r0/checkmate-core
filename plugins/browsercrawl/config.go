package main

import (
	"net/url"
	"regexp"
	"time"
)

const (
	pagineDefault     = 50
	maxPagine         = 500
	profonditaDefault = 3
	maxProfondita     = 10
	perModelloDefault = 20
	maxPerModello     = 200
	richiesteDefault  = 300
	richiesteMassime  = 2000
	maxEsclusioni     = 50
	maxLunghezzaRegex = 500
	pausaDefaultMs    = 500
	maxPausaMs        = 10000
	timeoutDefault    = 180 * time.Second
	timeoutMassimo    = 540 * time.Second
	paginaDefaultMs   = 20000
	paginaMinimaMs    = 1000
	paginaMassimaMs   = 60000
	attesaDefaultMs   = 1000
	attesaMassimaMs   = 10000
	larghezzaDefault  = 1280
	altezzaDefault    = 800
	minLarghezza      = 320
	maxLarghezza      = 1920
	minAltezza        = 240
	maxAltezza        = 1600

	userAgent   = "checkmate-browser-crawl/0.1"
	portaPagina = "page"

	maxLunghezzaURL = 4096
	maxEndpoint     = 2000
	maxScript       = 1000
	maxForm         = 500
	maxCampiForm    = 50
	maxAvvisi       = 50
	maxTitolo       = 200
	maxNomeCampo    = 100
	maxParametri    = 30
	maxPerPagina    = 2000
	maxHostEsterni  = 500
	maxRigheRobots  = 2000
	maxCorpoRobots  = 512 << 10
	maxCorpoPagina  = 2 << 20
	// minMemoriaMB e' il RLIMIT_DATA sotto cui Chromium non parte (come
	// web-screenshot: l'immagine Docker usa PLUGIN_MEMORY_MB=2048).
	minMemoriaMB = 1536
)

// memoriaMB e' sostituibile nei test.
var memoriaMB = limiteMemoriaMB

type config struct {
	URL              string   `json:"url"`
	URLPath          string   `json:"url_path"`
	MaxPagine        int      `json:"max_pages"`
	MaxProfondita    *int     `json:"max_depth"`
	PerModello       int      `json:"per_template"`
	MaxRichieste     int      `json:"max_requests"`
	Robots           *bool    `json:"respect_robots"`
	Escludi          []string `json:"exclude"`
	MantieniQuery    bool     `json:"keep_query"`
	Itera            *bool    `json:"iterate"`
	PausaMs          *int     `json:"delay_ms"`
	TimeoutMs        int      `json:"timeout_ms"`
	PageTimeoutMs    int      `json:"page_timeout_ms"`
	WaitMs           *int     `json:"wait_ms"`
	JavaScript       *bool    `json:"javascript"`
	Width            int      `json:"width"`
	Height           int      `json:"height"`
	TLSNonVerificato bool     `json:"ignore_tls_errors"`
	// Login host-bound e handoff con interazione umana (login.go). Tutti i
	// segreti si indicano per nome di variabile e devono essere legati
	// all'host di partenza (PLUGIN_SECRET_HOSTS).
	Login *loginConfig `json:"login"`
}

// opzioni e' la config validata, con i default applicati.
type opzioni struct {
	Base          *url.URL
	MaxPagine     int
	MaxProfondita int
	PerModello    int
	MaxRichieste  int
	Robots        bool
	Escludi       []*regexp.Regexp
	MantieniQuery bool
	Itera         bool
	Pausa         time.Duration
	Timeout       time.Duration
	PerPagina     time.Duration
	Attesa        time.Duration
	JS            bool
	IgnoraTLS     bool
	Larghezza     int
	Altezza       int
}

type browsercrawl struct{}
