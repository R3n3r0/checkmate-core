package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	urlOSV    = "https://api.osv.dev"
	EnvURLOSV = "OSV_LOOKUP_API_URL"
)

const (
	maxPacchettiDefault = 2000
	maxPacchettiMassimo = 10000
	dettagliDefault     = 100
	dettagliMassimo     = 500
	timeoutMassimo      = 2 * time.Minute
	// querybatch accetta al massimo 1000 interrogazioni per richiesta.
	perBatch        = 1000
	maxRispostaBat  = 16 << 20
	maxRispostaVuln = 2 << 20
	concorrenza     = 4
	maxDettaglio    = 1000
	maxRiferimenti  = 5
)

type config struct {
	// Asset e' l'host a cui appartiene l'inventario. Vuoto = il campo
	// asset/host delle righe, altrimenti l'hostname del processo.
	Asset string `json:"asset"`
	// Ecosystem e' l'ecosistema OSV delle righe che non lo indicano
	// (es. "Debian:12", "Alpine:v3.20", "PyPI", "npm"). Vince sul default
	// ricavato dal gestore di pacchetti.
	Ecosystem string `json:"ecosystem"`
	// MaxPacchetti limita i pacchetti interrogati. Default 2000, massimo 10000.
	MaxPacchetti int `json:"max_packages"`
	// MaxDettagli limita le vulnerabilita' di cui si leggono i dettagli.
	// Default 100, massimo 500. 0 non e' ammesso: usare il default.
	MaxDettagli int `json:"max_details"`
	// TimeoutMs limita l'intera esecuzione. Default e massimo 120000.
	TimeoutMs int `json:"timeout_ms"`
}

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return cfg, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.MaxPacchetti == 0 {
		cfg.MaxPacchetti = maxPacchettiDefault
	}
	if cfg.MaxPacchetti < 1 || cfg.MaxPacchetti > maxPacchettiMassimo {
		return cfg, fmt.Errorf("max_packages %d fuori scala (1-%d)", cfg.MaxPacchetti, maxPacchettiMassimo)
	}
	if cfg.MaxDettagli == 0 {
		cfg.MaxDettagli = dettagliDefault
	}
	if cfg.MaxDettagli < 1 || cfg.MaxDettagli > dettagliMassimo {
		return cfg, fmt.Errorf("max_details %d fuori scala (1-%d)", cfg.MaxDettagli, dettagliMassimo)
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	cfg.Ecosystem = strings.TrimSpace(cfg.Ecosystem)
	if cfg.Ecosystem != "" && !ecosistemaValido.MatchString(cfg.Ecosystem) {
		return cfg, fmt.Errorf("ecosistema %q non valido", cfg.Ecosystem)
	}
	return cfg, nil
}
