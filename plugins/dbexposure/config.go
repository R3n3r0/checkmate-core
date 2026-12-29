package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/xform"
)

type config struct {
	Host     string `json:"host"`
	HostPath string `json:"host_path"`
	// Services limita le sonde a questi servizi. Vuoto = tutti.
	Services []string `json:"services"`
	// Ports sostituisce la porta di default di un servizio.
	Ports map[string]int `json:"ports"`
	// TimeoutMs limita ogni sonda (connessione e dialogo). Default 5000,
	// massimo 60000. L'intera esecuzione non supera comunque 2 minuti.
	TimeoutMs int `json:"timeout_ms"`
}

// hostValido ammette hostname e IP (anche IPv6), niente spazi ne' opzioni.
var hostValido = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]*$`)

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if len(raw) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutSonda {
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutSonda.Milliseconds())
	}
	if len(cfg.Services) > len(Servizi) {
		return cfg, fmt.Errorf("services: al massimo %d voci", len(Servizi))
	}
	for nome, p := range cfg.Ports {
		if _, ok := indiceServizi[nome]; !ok {
			return cfg, fmt.Errorf("ports: servizio %q sconosciuto (ammessi %s)", tronca(nome, 40), strings.Join(nomiServizi(), ", "))
		}
		if p < 1 || p > 65535 {
			return cfg, fmt.Errorf("ports: porta %d di %s fuori scala (1-65535)", p, nome)
		}
	}
	return cfg, nil
}

// sondaScelta e' un servizio con la porta effettiva.
type sondaScelta struct {
	Servizio
	PortaEff int
}

func scegliServizi(cfg config) ([]sondaScelta, error) {
	voluti := map[string]bool{}
	for _, s := range cfg.Services {
		s = strings.ToLower(strings.TrimSpace(s))
		if _, ok := indiceServizi[s]; !ok {
			return nil, fmt.Errorf("servizio %q sconosciuto: ammessi %s", tronca(s, 40), strings.Join(nomiServizi(), ", "))
		}
		voluti[s] = true
	}
	var out []sondaScelta
	for _, s := range Servizi {
		if len(voluti) > 0 && !voluti[s.Nome] {
			continue
		}
		p := s.Porta
		if q, ok := cfg.Ports[s.Nome]; ok {
			p = q
		}
		out = append(out, sondaScelta{Servizio: s, PortaEff: p})
	}
	return out, nil
}

func risolviHost(cfg config, dati map[string]any) (string, error) {
	h := strings.TrimSpace(cfg.Host)
	if h == "" {
		v, ok := xform.SoloValore(dati, "host")
		if !ok {
			return "", fmt.Errorf("host mancante: indicalo in configurazione o collega un nodo a monte")
		}
		if p := strings.TrimSpace(cfg.HostPath); p != "" {
			got, trovato := xform.Lookup(v, p)
			if !trovato {
				return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
			}
			v = got
		}
		if _, ok := v.(string); !ok {
			return "", fmt.Errorf("l'host in ingresso non e' una stringa: indica host_path")
		}
		h = strings.TrimSpace(xform.ToString(v))
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if h == "" {
		return "", fmt.Errorf("host vuoto")
	}
	if len(h) > 253 || !hostValido.MatchString(h) {
		return "", fmt.Errorf("host non valido: %q — ammessi hostname e IP", tronca(h, 80))
	}
	return h, nil
}
