package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if t := bytes.TrimSpace(raw); len(t) > 0 && string(t) != "null" {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("config non valida: %w", err)
		}
	}
	return cfg, nil
}

func intervallo(nome string, v, def, max int) (int, error) {
	if v == 0 {
		return def, nil
	}
	if v < 1 || v > max {
		return 0, fmt.Errorf("%s %d fuori scala (1-%d)", nome, v, max)
	}
	return v, nil
}

func valida(cfg config) (opzioni, error) {
	o := opzioni{SourceMap: cfg.SourceMap == nil || *cfg.SourceMap, IndovinaMap: cfg.IndovinaMap,
		Pausa: pausaDefaultMs * time.Millisecond, Timeout: timeoutDefault, Insicuro: cfg.TLSNonVerificato}
	var err error
	if o.MaxScript, err = intervallo("max_scripts", cfg.MaxScript, scriptDefault, maxScriptMassimo); err != nil {
		return o, err
	}
	kb, err := intervallo("max_script_kb", cfg.MaxScriptKB, scriptKBDefault, maxScriptKB)
	if err != nil {
		return o, err
	}
	o.MaxByteScript = int64(kb) << 10
	mb, err := intervallo("max_total_mb", cfg.MaxTotaleMB, totaleMBDefault, maxTotaleMB)
	if err != nil {
		return o, err
	}
	o.MaxTotale = int64(mb) << 20
	mkb, err := intervallo("max_map_kb", cfg.MaxMapKB, mapKBDefault, maxMapKB)
	if err != nil {
		return o, err
	}
	o.MaxMap = int64(mkb) << 10
	if len(cfg.CDN) > maxCDN {
		return o, fmt.Errorf("cdn_allowlist: al massimo %d host", maxCDN)
	}
	for _, h := range cfg.CDN {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if !hostCDN.MatchString(h) {
			return o, fmt.Errorf("cdn_allowlist: %q non e' un nome di host (es. cdn.example.net o *.example.net)", tronca(h, 80))
		}
		o.CDN = append(o.CDN, h)
	}
	if len(cfg.Regole) > maxRegoleCfg || len(cfg.Escludi) > maxRegoleCfg {
		return o, fmt.Errorf("rules e disable_rules: al massimo %d voci", maxRegoleCfg)
	}
	note := map[string]bool{}
	for _, id := range IDRegole() {
		note[id] = true
	}
	controlla := func(campo string, l []string) error {
		for _, id := range l {
			if !note[strings.TrimSpace(id)] {
				return fmt.Errorf("%s: regola %q sconosciuta (ammesse: %s)", campo, tronca(id, 60), strings.Join(IDRegole(), ", "))
			}
		}
		return nil
	}
	if err := controlla("rules", cfg.Regole); err != nil {
		return o, err
	}
	if err := controlla("disable_rules", cfg.Escludi); err != nil {
		return o, err
	}
	if len(cfg.Regole) > 0 || len(cfg.Escludi) > 0 {
		o.Regole = map[string]bool{}
		base := cfg.Regole
		if len(base) == 0 {
			base = IDRegole()
		}
		for _, id := range base {
			o.Regole[strings.TrimSpace(id)] = true
		}
		for _, id := range cfg.Escludi {
			delete(o.Regole, strings.TrimSpace(id))
		}
		if len(o.Regole) == 0 {
			return o, fmt.Errorf("nessuna regola attiva: rules e disable_rules si annullano")
		}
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
	return o, nil
}
