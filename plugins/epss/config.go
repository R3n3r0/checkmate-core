package main

import (
	"encoding/json"
	"fmt"
	"math"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

const (
	urlEPSS = "https://api.first.org/data/v1/epss"
	// EnvURLEPSS sostituisce la URL dell'API; esiste per i test.
	EnvURLEPSS = "EPSS_SCORE_URL"

	blocco         = 100 // CVE per richiesta: la query resta sotto i 2000 caratteri
	maxRisposta    = 2 << 20
	maxCVEDefault  = 1000
	maxCVEMassimo  = 5000
	sogliaDefault  = 0.5
	riferimentoEPS = "https://www.first.org/epss/"
)

// Limite verso FIRST, condiviso fra le esecuzioni del processo. FIRST non
// pubblica un numero preciso per l'accesso pubblico: 30 richieste al minuto
// (3000 CVE) sono prudenti.
var limite = &enrich.Limitatore{Max: 30, Finestra: time.Minute}

type config struct {
	// Soglia EPSS (0-1). Default 0.5.
	Soglia *float64 `json:"threshold"`
	// Soglia di percentile (0-1) alternativa: 0 o assente = non usata.
	SogliaPercentile float64 `json:"percentile_threshold"`
	// Gravita' minima delle CVE oltre soglia. Default high.
	Severity  string `json:"severity"`
	MaxCVE    int    `json:"max_cves"`
	TimeoutMs int    `json:"timeout_ms"`
}

type opzioni struct {
	soglia, sogliaPerc float64
	sev                plugincontract.Severity
	maxCVE             int
	timeout            time.Duration
}

func leggiConfig(raw json.RawMessage) (opzioni, error) {
	var cfg config
	o := opzioni{soglia: sogliaDefault}
	if err := enrich.LeggiConfig(raw, &cfg); err != nil {
		return o, err
	}
	if cfg.Soglia != nil {
		if math.IsNaN(*cfg.Soglia) || *cfg.Soglia < 0 || *cfg.Soglia > 1 {
			return o, fmt.Errorf("threshold %v fuori scala (0-1)", *cfg.Soglia)
		}
		o.soglia = *cfg.Soglia
	}
	if math.IsNaN(cfg.SogliaPercentile) || cfg.SogliaPercentile < 0 || cfg.SogliaPercentile > 1 {
		return o, fmt.Errorf("percentile_threshold %v fuori scala (0-1)", cfg.SogliaPercentile)
	}
	o.sogliaPerc = cfg.SogliaPercentile
	var err error
	if o.sev, err = enrich.LeggiGravita("severity", cfg.Severity, plugincontract.SeverityHigh); err != nil {
		return o, err
	}
	if o.maxCVE, err = enrich.Intervallo("max_cves", cfg.MaxCVE, maxCVEDefault, 1, maxCVEMassimo); err != nil {
		return o, err
	}
	if o.timeout, err = enrich.Timeout(cfg.TimeoutMs); err != nil {
		return o, err
	}
	return o, nil
}
