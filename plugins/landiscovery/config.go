package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/findingkit"
)

// --- configurazione ---

// opzioni e' la config validata.
type opzioni struct {
	sonde        map[string]bool
	descrizione  bool
	passivo      bool
	passivi      map[string]bool
	durata       time.Duration
	interfaccia  string
	intervallo   time.Duration
	ritentativi  int
	timeout      time.Duration
	hostPath     string
	targetConfig []string
}

func leggiConfig(raw json.RawMessage) (opzioni, error) {
	var cfg config
	o := opzioni{sonde: map[string]bool{}, passivi: map[string]bool{}, descrizione: true,
		ritentativi: ritentiDefault, timeout: timeoutDefault, durata: passivoDefault * time.Second}
	if err := findingkit.LeggiConfig(raw, &cfg); err != nil {
		return o, err
	}
	if len(cfg.Targets) > maxTargets {
		return o, fmt.Errorf("targets: al massimo %d voci", maxTargets)
	}
	o.targetConfig = cfg.Targets
	o.hostPath = strings.TrimSpace(cfg.HostPath)
	var err error
	if o.sonde, err = scelte("probes", cfg.Probes, sondeNote); err != nil {
		return o, err
	}
	if o.passivi, err = scelte("passive_protocols", cfg.ProtocolliPassivi, passiviNoti); err != nil {
		return o, err
	}
	if cfg.UPnPDescrizione != nil {
		o.descrizione = *cfg.UPnPDescrizione
	}
	o.passivo = cfg.Passivo
	if cfg.SecondiPassivi != 0 {
		if cfg.SecondiPassivi < passivoMinimo || cfg.SecondiPassivi > passivoMassimo {
			return o, fmt.Errorf("passive_seconds %d fuori scala (%d-%d)", cfg.SecondiPassivi, passivoMinimo, passivoMassimo)
		}
		o.durata = time.Duration(cfg.SecondiPassivi) * time.Second
	}
	if s := strings.TrimSpace(cfg.Interfaccia); s != "" {
		if !ifaceValida.MatchString(s) {
			return o, fmt.Errorf("interface %q non valida", findingkit.Tronca(s, 40))
		}
		o.interfaccia = s
	}
	rate := rateDefault
	if cfg.Rate != 0 {
		if cfg.Rate < 1 || cfg.Rate > rateMassimo {
			return o, fmt.Errorf("rate %d fuori scala (1-%d)", cfg.Rate, rateMassimo)
		}
		rate = cfg.Rate
	}
	o.intervallo = time.Second / time.Duration(rate)
	if cfg.Ritentativi != nil {
		if *cfg.Ritentativi < 0 || *cfg.Ritentativi > maxRitentativi {
			return o, fmt.Errorf("retries %d fuori scala (0-%d)", *cfg.Ritentativi, maxRitentativi)
		}
		o.ritentativi = *cfg.Ritentativi
	}
	if cfg.TimeoutMs != 0 {
		if cfg.TimeoutMs < 100 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
			return o, fmt.Errorf("timeout_ms %d fuori scala (100-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
		}
		o.timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	if !o.passivo && len(cfg.ProtocolliPassivi) > 0 {
		return o, fmt.Errorf("passive_protocols senza passive: attiva l'ascolto o togli il campo")
	}
	return o, nil
}

// scelte valida un elenco di voci note; vuoto = tutte.
func scelte(campo string, in, note []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(in) > len(note) {
		return nil, fmt.Errorf("%s: al massimo %d voci", campo, len(note))
	}
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if !contiene(note, s) {
			return nil, fmt.Errorf("%s: %q sconosciuto (%s)", campo, findingkit.Tronca(s, 40), strings.Join(note, ", "))
		}
		if out[s] {
			return nil, fmt.Errorf("%s: %q ripetuto", campo, s)
		}
		out[s] = true
	}
	if len(out) == 0 {
		for _, s := range note {
			out[s] = true
		}
	}
	return out, nil
}
