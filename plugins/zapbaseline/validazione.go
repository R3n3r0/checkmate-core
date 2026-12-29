package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/findingkit"
)

// Tetti all'esecuzione. ZAP con lo spider e la scansione passiva gira per
// qualche minuto e chiede piu' memoria degli altri strumenti: i massimi
// tengono il nodo sotto i 10 minuti di FLOW_NODE_TIMEOUT.
const (
	spiderDefault      = 2
	spiderMassimo      = 5
	profonditaDefault  = 5
	profonditaMassima  = 10
	figliMassimo       = 1000
	passivaDefault     = 3
	passivaMassima     = 5
	heapDefault        = 1024
	heapMinimo         = 512
	heapMassimo        = 1536
	timeoutDefault     = 8 * time.Minute
	timeoutMassimo     = 9 * time.Minute
	timeoutMinimo      = time.Minute
	maxEsclusi         = 50
	maxRegoleSpente    = 100
	maxLunghezzaURL    = 2048
	timeoutSonda       = 5 * time.Second
	kind               = "dast-alert"
	memoriaMinimaMiB   = 1536
	cpuMinimaSecondi   = 300
	maxStdoutZAP       = 4 << 20
	maxStderrZAP       = 64 << 10
	maxRapporto        = 64 << 20
	maxAvvisi          = 5000
	maxFinding         = 2000
	maxIstanzeEvidence = 10
	// limiteSistemico e' alert.systemicLimit di ZAP: le istanze conservate per
	// ogni avviso sistemico (default di ZAP 5).
	limiteSistemico = 1000
)

// dirZAP e' la directory di ZAP dentro il rootfs. E' una variabile solo
// perche' i test la puntino a una directory temporanea.
var dirZAP = "/opt/zap"

var (
	rischi      = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3}
	confidenze  = map[string]int{"low": 1, "medium": 2, "high": 3, "confirmed": 4}
	etichettaDN = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	segmentoOK  = regexp.MustCompile(`^/[A-Za-z0-9._~%!$&'()*+,;=:@/-]{0,199}$`)
)

// impostazioni e' la config validata, con i default applicati.
type impostazioni struct {
	cfg        config
	spider     int
	profondita int
	figli      int
	passiva    int
	heap       int
	timeout    time.Duration
	minRischio int
	minConf    int
	esclusi    []string
	regole     []int
	perAlert   bool
}

// leggiConfig decodifica la config rifiutando i campi sconosciuti.
func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	err := findingkit.LeggiConfig(raw, &cfg)
	return cfg, err
}

// Valida controlla la config e applica i default.
func Valida(cfg config) (impostazioni, error) {
	imp := impostazioni{cfg: cfg, spider: spiderDefault, profondita: profonditaDefault, passiva: passivaDefault, heap: heapDefault, timeout: timeoutDefault, minRischio: 1, minConf: 1}
	var err error
	if imp.spider, err = intero("spider_minutes", cfg.SpiderMinuti, spiderDefault, 1, spiderMassimo); err != nil {
		return imp, err
	}
	if imp.profondita, err = intero("spider_depth", cfg.Profondita, profonditaDefault, 1, profonditaMassima); err != nil {
		return imp, err
	}
	if cfg.MaxFigli < 0 || cfg.MaxFigli > figliMassimo {
		return imp, fmt.Errorf("spider_max_children %d fuori scala (0-%d)", cfg.MaxFigli, figliMassimo)
	}
	imp.figli = cfg.MaxFigli
	if imp.passiva, err = intero("passive_wait_minutes", cfg.AttesaPassiva, passivaDefault, 1, passivaMassima); err != nil {
		return imp, err
	}
	if imp.heap, err = intero("heap_mb", cfg.HeapMB, heapDefault, heapMinimo, heapMassimo); err != nil {
		return imp, err
	}
	if cfg.TimeoutMs != 0 {
		imp.timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
		if imp.timeout < timeoutMinimo || imp.timeout > timeoutMassimo {
			return imp, fmt.Errorf("timeout_ms %d fuori scala (%d-%d)", cfg.TimeoutMs, timeoutMinimo.Milliseconds(), timeoutMassimo.Milliseconds())
		}
	}
	// Spider e attesa passiva devono stare nel timeout, con un minuto per
	// l'avvio di ZAP e il rapporto.
	if d := time.Duration(imp.spider+imp.passiva+1) * time.Minute; d > imp.timeout {
		return imp, fmt.Errorf("spider_minutes + passive_wait_minutes + 1 minuto di avvio (%s) superano timeout_ms (%s)", d, imp.timeout)
	}
	if cfg.MinRischio != "" {
		v, ok := rischi[cfg.MinRischio]
		if !ok {
			return imp, fmt.Errorf("min_risk %q non valido (info, low, medium, high)", findingkit.Tronca(cfg.MinRischio, 20))
		}
		imp.minRischio = v
	}
	if cfg.MinConfidenza != "" {
		v, ok := confidenze[cfg.MinConfidenza]
		if !ok {
			return imp, fmt.Errorf("min_confidence %q non valida (low, medium, high, confirmed)", findingkit.Tronca(cfg.MinConfidenza, 20))
		}
		imp.minConf = v
	}
	switch cfg.Raggruppa {
	case "", "path":
	case "alert":
		imp.perAlert = true
	default:
		return imp, fmt.Errorf("group_by %q non valido (path, alert)", findingkit.Tronca(cfg.Raggruppa, 20))
	}
	if len(cfg.Esclusi) > maxEsclusi {
		return imp, fmt.Errorf("exclude_paths: %d voci, al massimo %d", len(cfg.Esclusi), maxEsclusi)
	}
	for _, p := range cfg.Esclusi {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !segmentoOK.MatchString(p) {
			return imp, fmt.Errorf("exclude_paths: %q non e' un path che inizia con /", findingkit.Tronca(p, 60))
		}
		imp.esclusi = append(imp.esclusi, p)
	}
	if len(cfg.RegoleSpente) > maxRegoleSpente {
		return imp, fmt.Errorf("disable_rules: %d voci, al massimo %d", len(cfg.RegoleSpente), maxRegoleSpente)
	}
	for _, r := range cfg.RegoleSpente {
		if r < 1 || r > 999999 {
			return imp, fmt.Errorf("disable_rules: id %d non valido", r)
		}
		imp.regole = append(imp.regole, r)
	}
	if s := strings.TrimSpace(cfg.SpecURL); s != "" {
		if _, err := urlSpec(s); err != nil {
			return imp, err
		}
	}
	return imp, nil
}

func intero(campo string, v, def, min, max int) (int, error) {
	if v == 0 {
		return def, nil
	}
	if v < min || v > max {
		return 0, fmt.Errorf("%s %d fuori scala (%d-%d)", campo, v, min, max)
	}
	return v, nil
}
