package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/findingkit"
)

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if err := findingkit.LeggiConfig(raw, &cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// valida controlla i limiti e applica i default. La URL si valida a parte,
// perche' puo' arrivare dal nodo a monte.
func valida(cfg config) (opzioni, error) {
	o := opzioni{
		MaxPagine: pagineDefault, MaxProfondita: profonditaDefault, PerModello: perModelloDefault,
		MaxRichieste: richiesteDefault, Robots: cfg.Robots == nil || *cfg.Robots,
		MantieniQuery: cfg.MantieniQuery, Itera: cfg.Itera == nil || *cfg.Itera,
		Pausa: pausaDefaultMs * time.Millisecond, Timeout: timeoutDefault,
		PerPagina: paginaDefaultMs * time.Millisecond, Attesa: attesaDefaultMs * time.Millisecond,
		JS: cfg.JavaScript == nil || *cfg.JavaScript, IgnoraTLS: cfg.TLSNonVerificato,
		Larghezza: larghezzaDefault, Altezza: altezzaDefault,
	}
	var err error
	if o.MaxPagine, err = intervallo("max_pages", cfg.MaxPagine, pagineDefault, 1, maxPagine); err != nil {
		return o, err
	}
	if cfg.MaxProfondita != nil {
		if *cfg.MaxProfondita < 0 || *cfg.MaxProfondita > maxProfondita {
			return o, fmt.Errorf("max_depth %d fuori scala (0-%d)", *cfg.MaxProfondita, maxProfondita)
		}
		o.MaxProfondita = *cfg.MaxProfondita
	}
	if o.PerModello, err = intervallo("per_template", cfg.PerModello, perModelloDefault, 1, maxPerModello); err != nil {
		return o, err
	}
	if o.MaxRichieste, err = intervallo("max_requests", cfg.MaxRichieste, richiesteDefault, 1, richiesteMassime); err != nil {
		return o, err
	}
	if len(cfg.Escludi) > maxEsclusioni {
		return o, fmt.Errorf("exclude: al massimo %d espressioni", maxEsclusioni)
	}
	for i, e := range cfg.Escludi {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if len(e) > maxLunghezzaRegex {
			return o, fmt.Errorf("exclude[%d]: espressione oltre %d caratteri", i, maxLunghezzaRegex)
		}
		re, err := regexp.Compile(e)
		if err != nil {
			return o, fmt.Errorf("exclude[%d]: espressione non valida: %v", i, err)
		}
		o.Escludi = append(o.Escludi, re)
	}
	if cfg.PausaMs != nil {
		if *cfg.PausaMs < 0 || *cfg.PausaMs > maxPausaMs {
			return o, fmt.Errorf("delay_ms %d fuori scala (0-%d)", *cfg.PausaMs, maxPausaMs)
		}
		o.Pausa = time.Duration(*cfg.PausaMs) * time.Millisecond
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return o, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	if cfg.TimeoutMs > 0 {
		o.Timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	ms, err := intervallo("page_timeout_ms", cfg.PageTimeoutMs, paginaDefaultMs, paginaMinimaMs, paginaMassimaMs)
	if err != nil {
		return o, err
	}
	o.PerPagina = time.Duration(ms) * time.Millisecond
	// wait_ms 0 e' un valore valido: il default vale solo se il campo manca.
	if cfg.WaitMs != nil {
		if *cfg.WaitMs < 0 || *cfg.WaitMs > attesaMassimaMs {
			return o, fmt.Errorf("wait_ms %d fuori scala (0-%d)", *cfg.WaitMs, attesaMassimaMs)
		}
		o.Attesa = time.Duration(*cfg.WaitMs) * time.Millisecond
	}
	if o.Larghezza, err = intervallo("width", cfg.Width, larghezzaDefault, minLarghezza, maxLarghezza); err != nil {
		return o, err
	}
	if o.Altezza, err = intervallo("height", cfg.Height, altezzaDefault, minAltezza, maxAltezza); err != nil {
		return o, err
	}
	return o, nil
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
