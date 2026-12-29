package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

type config struct {
	// Host e' l'asset dei finding quando le righe in ingresso non lo dicono
	// (una lista di CPE, o i soli services di nmap).
	Host string `json:"host"`
	// CPEs da interrogare oltre a quelli in ingresso.
	CPEs []string `json:"cpes"`
	// Match: "cpe_name" (default) o "virtual". Vedi la documentazione.
	Match string `json:"match"`
	// MaxCPE limita le interrogazioni per esecuzione. Default 20, massimo 100.
	MaxCPE int `json:"max_cpes"`
	// PerCPE e' il numero massimo di CVE lette per CPE. Default 200, massimo 2000.
	PerCPE int `json:"results_per_cpe"`
	// APIKeyEnv e' il NOME della variabile che contiene la chiave NVD.
	APIKeyEnv string `json:"api_key_env"`
	// TimeoutMs limita l'intera esecuzione. Default e massimo 120000.
	TimeoutMs int `json:"timeout_ms"`
}

const (
	maxCPEDefault    = 20
	maxCPEMassimo    = 100
	perCPEDefault    = 200
	perCPEMassimo    = 2000
	timeoutMassimo   = 2 * time.Minute
	maxDettaglio     = 1000
	maxRiferimenti   = 5
	maxRigheIngresso = 10000
)

var nomeVariabile = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return cfg, fmt.Errorf("config non valida: %w", err)
		}
	}
	switch cfg.Match {
	case "":
		cfg.Match = "cpe_name"
	case "cpe_name", "virtual":
	default:
		return cfg, fmt.Errorf("match %q non valido (cpe_name o virtual)", cfg.Match)
	}
	if cfg.MaxCPE == 0 {
		cfg.MaxCPE = maxCPEDefault
	}
	if cfg.MaxCPE < 1 || cfg.MaxCPE > maxCPEMassimo {
		return cfg, fmt.Errorf("max_cpes %d fuori scala (1-%d)", cfg.MaxCPE, maxCPEMassimo)
	}
	if cfg.PerCPE == 0 {
		cfg.PerCPE = perCPEDefault
	}
	if cfg.PerCPE < 1 || cfg.PerCPE > perCPEMassimo {
		return cfg, fmt.Errorf("results_per_cpe %d fuori scala (1-%d)", cfg.PerCPE, perCPEMassimo)
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	if n := strings.TrimSpace(cfg.APIKeyEnv); n != "" && !nomeVariabile.MatchString(n) {
		return cfg, fmt.Errorf("api_key_env deve essere il nome di una variabile d'ambiente, non il suo valore")
	}
	if len(cfg.CPEs) > maxCPEMassimo*10 {
		return cfg, fmt.Errorf("troppi CPE in configurazione")
	}
	return cfg, nil
}

// chiaveAPI legge la chiave. Come per notify, se la variabile e' indicata ma
// vuota si fallisce: andare avanti senza chiave cambierebbe i limiti senza
// che l'utente lo sappia. L'errore cita il nome, mai il valore.
func chiaveAPI(cfg config) (string, error) {
	n := strings.TrimSpace(cfg.APIKeyEnv)
	if n == "" {
		return "", nil
	}
	v := strings.TrimSpace(os.Getenv(n))
	if v == "" {
		return "", fmt.Errorf("la variabile d'ambiente %q e' vuota o non impostata (va elencata anche in PLUGIN_ENV_ALLOW)", n)
	}
	if strings.ContainsAny(v, "\r\n") {
		return "", fmt.Errorf("la variabile d'ambiente %q contiene un a capo", n)
	}
	return v, nil
}
