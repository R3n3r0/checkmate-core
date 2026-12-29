// js-secrets cerca segreti nel JavaScript pubblico di un sito: scarica la
// pagina, gli script inline e quelli esterni dello stesso sito (piu' i CDN in
// allowlist) e le loro source map, e applica regole sui formati dei token
// (AWS, GitHub, Stripe, Slack, chiavi private, JWT...), con l'entropia solo
// come filtro dopo un match. Dallo stesso JavaScript estrae gli endpoint e
// gli host interni, che riaprono la discovery (api-surface,
// subdomain-takeover).
//
// Il plugin maneggia segreti veri. Il valore non finisce MAI in key, title,
// detail, evidence, result, log o errori: la Key e' <regola>/<impronta>
// (secretmask.Chiave, la stessa di repo-scan e iac-scan, cosi' lo stesso
// segreto si correla per impronta), in evidence va il valore mascherato.
// Nessuna verifica attiva delle credenziali: provarle sarebbe usarle.
//
// Solo GET via netguard. Limiti su numero di script, byte per script, byte
// totali e dimensione delle source map, anche per restare sotto RLIMIT_DATA.
package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"regexp"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type config struct {
	// URL della pagina (o di uno script). Vuoto = dal dato in ingresso, che
	// puo' essere anche la lista scripts di web-crawl.
	URL string `json:"url"`
	// URLPath estrae la URL da un oggetto in ingresso.
	URLPath string `json:"url_path"`
	// Sito e' l'origine a cui attribuire i finding quando in ingresso arriva
	// una lista di script. Vuoto = il primo script che non e' di un CDN.
	Sito string `json:"site"`
	// CDN sono gli host esterni da cui si scaricano comunque gli script: un
	// nome esatto o *.dominio.
	CDN []string `json:"cdn_allowlist"`
	// MaxScript e' il numero massimo di script scaricati. Default 30.
	MaxScript int `json:"max_scripts"`
	// MaxScriptKB per script. Default 2048, massimo 10240.
	MaxScriptKB int `json:"max_script_kb"`
	// MaxTotaleMB su tutta l'esecuzione. Default 20, massimo 64.
	MaxTotaleMB int `json:"max_total_mb"`
	// SourceMap scarica le source map dichiarate (default true).
	SourceMap *bool `json:"source_maps"`
	// IndovinaMap prova <script>.map quando lo script non ne dichiara una.
	IndovinaMap bool `json:"guess_source_maps"`
	// MaxMapKB per source map. Default 5120, massimo 20480.
	MaxMapKB int `json:"max_map_kb"`
	// Regole limita le regole a questi ID; Escludi ne toglie alcune.
	Regole  []string `json:"rules"`
	Escludi []string `json:"disable_rules"`
	// PausaMs fra una richiesta e l'altra. Default 100.
	PausaMs *int `json:"delay_ms"`
	// TimeoutMs dell'intera esecuzione. Default 120000, massimo 300000.
	TimeoutMs int `json:"timeout_ms"`
	// TLSNonVerificato accetta certificati non validi.
	TLSNonVerificato bool `json:"insecure_tls"`
}

const (
	kindSegreto   = "js-secret"
	kindSourceMap = "source-map"

	scriptDefault    = 30
	maxScriptMassimo = 200
	scriptKBDefault  = 2048
	maxScriptKB      = 10240
	totaleMBDefault  = 20
	maxTotaleMB      = 64
	mapKBDefault     = 5120
	maxMapKB         = 20480
	maxCDN           = 50
	maxRegoleCfg     = 64
	pausaDefaultMs   = 100
	maxPausaMs       = 10000
	timeoutDefault   = 120 * time.Second
	timeoutMassimo   = 300 * time.Second
	timeoutRichiesta = 30 * time.Second
	maxLunghezzaURL  = 4096
	maxCorpoPagina   = 2 << 20
	maxRighe         = 5000
	maxInline        = 200
	maxScriptLista   = 2000
	maxAvvisi        = 50
	maxLuoghi        = 5
	maxRedirect      = 3
	maxHeader        = 64 << 10
	userAgent        = "Mozilla/5.0 (compatible; checkmate-js-secrets/0.1)"
)

// radiciTLS sono le radici per la verifica dei certificati: nil = quelle di
// sistema. I test vi mettono il certificato di httptest.
var radiciTLS *x509.CertPool

var hostCDN = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

type jssecrets struct{}

// opzioni e' la config validata.
type opzioni struct {
	CDN           []string
	MaxScript     int
	MaxByteScript int64
	MaxTotale     int64
	SourceMap     bool
	IndovinaMap   bool
	MaxMap        int64
	Regole        map[string]bool
	Pausa         time.Duration
	Timeout       time.Duration
	Insicuro      bool
}

func (jssecrets) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	o, err := valida(cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}
	b, err := bersaglio(cfg, in.Data, o)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(err))
	}
	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	s := nuovaScansione(o, b)
	s.esegui(cctx)
	if ctx.Err() != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(ctx.Err()))
	}
	return s.output(), nil
}

var Plugin plugincontract.Plugin = jssecrets{}

func main() { serve.Serve(Plugin) }
