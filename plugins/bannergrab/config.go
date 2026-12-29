package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"time"
)

type config struct {
	Host     string `json:"host"`
	HostPath string `json:"host_path"`
	// Porte da interrogare. Vuoto = prese dal nodo a monte.
	Porte []int `json:"ports"`
	// PorteHTTP sono le porte su cui, se il servizio tace, si manda HEAD /.
	// Vuoto = l'elenco predefinito.
	PorteHTTP []int `json:"http_ports"`
	// TimeoutMs e' il timeout di connessione per porta. Default 3000.
	TimeoutMs int `json:"timeout_ms"`
	// AttesaMs e' quanto si aspetta il banner. Default 2000.
	AttesaMs int `json:"wait_ms"`
	// Parallelismo: porte interrogate insieme. Default 8, massimo 32.
	Parallelismo int `json:"concurrency"`
}

const (
	timeoutDefault  = 3000
	maxTimeoutMs    = 10000
	attesaDefault   = 2000
	maxAttesaMs     = 5000
	parDefault      = 8
	maxParallelismo = 32
	maxPorte        = 100
	maxRigheIngr    = 1000
	maxBanner       = 4096 // byte letti per porta
	maxTesto        = 512  // caratteri del banner riportati
	maxNome         = 253
	durataMassima   = 2 * time.Minute
	// codaBanner e' quanto si aspetta ancora dopo i primi byte: i banner su
	// piu' righe (SMTP, FTP) arrivano spesso in piu' segmenti.
	codaBanner = 300 * time.Millisecond

	kind = "service-banner"
)

// porteHTTP sono le porte in chiaro su cui di solito risponde un server web.
var porteHTTP = []int{80, 81, 591, 2080, 3000, 5000, 5601, 7001, 8000, 8008, 8080, 8081, 8088, 8180, 8888, 9000, 9090, 9200}

var hostValido = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]*$`)

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if t := bytes.TrimSpace(raw); len(t) > 0 && string(t) != "null" {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.TimeoutMs == 0 {
		cfg.TimeoutMs = timeoutDefault
	}
	if cfg.TimeoutMs < 1 || cfg.TimeoutMs > maxTimeoutMs {
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, maxTimeoutMs)
	}
	if cfg.AttesaMs == 0 {
		cfg.AttesaMs = attesaDefault
	}
	if cfg.AttesaMs < 1 || cfg.AttesaMs > maxAttesaMs {
		return cfg, fmt.Errorf("wait_ms %d fuori scala (1-%d)", cfg.AttesaMs, maxAttesaMs)
	}
	if cfg.Parallelismo == 0 {
		cfg.Parallelismo = parDefault
	}
	if cfg.Parallelismo < 1 || cfg.Parallelismo > maxParallelismo {
		return cfg, fmt.Errorf("concurrency %d fuori scala (1-%d)", cfg.Parallelismo, maxParallelismo)
	}
	for _, l := range []struct {
		nome  string
		porte []int
	}{{"ports", cfg.Porte}, {"http_ports", cfg.PorteHTTP}} {
		if len(l.porte) > maxPorte {
			return cfg, fmt.Errorf("%s: troppe porte (%d, massimo %d)", l.nome, len(l.porte), maxPorte)
		}
		for _, p := range l.porte {
			if p < 1 || p > 65535 {
				return cfg, fmt.Errorf("%s: porta %d fuori scala (1-65535)", l.nome, p)
			}
		}
	}
	return cfg, nil
}
