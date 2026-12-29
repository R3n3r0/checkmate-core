package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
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

// valida applica default e tetti. base serve a verificare che spec_url sia
// sullo stesso host; nil (dagli esempi del manifest) salta quel controllo.
func valida(cfg config, base *url.URL) (opzioni, error) {
	o := opzioni{
		SpecPaths: specDefault, GraphQL: cfg.GraphQL == nil || *cfg.GraphQL, GraphQLPaths: graphqlDefault,
		Introspection: cfg.Introspection == nil || *cfg.Introspection, DocsUI: cfg.DocsUI == nil || *cfg.DocsUI,
		Probe: cfg.Probe, MaxProbes: probeDefault, MaxOperazioni: operazioniDefault,
		Timeout: timeoutDefault, Insicuro: cfg.TLSNonVerificato,
	}
	var err error
	if len(cfg.SpecPaths) > 0 {
		if o.SpecPaths, err = percorsi("spec_paths", cfg.SpecPaths); err != nil {
			return o, err
		}
	}
	if len(cfg.GraphQLPaths) > 0 {
		if o.GraphQLPaths, err = percorsi("graphql_paths", cfg.GraphQLPaths); err != nil {
			return o, err
		}
	}
	if s := strings.TrimSpace(cfg.SpecURL); s != "" {
		u, err := NormalizzaURL(s)
		if err != nil {
			return o, fmt.Errorf("spec_url: %w", err)
		}
		if base != nil && !strings.EqualFold(u.Hostname(), base.Hostname()) {
			return o, fmt.Errorf("spec_url deve stare sullo stesso host del bersaglio (%s)", base.Hostname())
		}
		o.SpecURL = u
	}
	if cfg.MaxProbes != 0 {
		if cfg.MaxProbes < 1 || cfg.MaxProbes > maxProbe {
			return o, fmt.Errorf("max_probes %d fuori scala (1-%d)", cfg.MaxProbes, maxProbe)
		}
		o.MaxProbes = cfg.MaxProbes
	}
	if cfg.MaxOperations != 0 {
		if cfg.MaxOperations < 1 || cfg.MaxOperations > maxOperazioniTetto {
			return o, fmt.Errorf("max_operations %d fuori scala (1-%d)", cfg.MaxOperations, maxOperazioniTetto)
		}
		o.MaxOperazioni = cfg.MaxOperations
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return o, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	if cfg.TimeoutMs > 0 {
		o.Timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	return o, nil
}

// percorsi valida un elenco di percorsi assoluti, senza doppioni.
func percorsi(campo string, l []string) ([]string, error) {
	if len(l) > maxPercorsi {
		return nil, fmt.Errorf("%s: %d percorsi, al massimo %d", campo, len(l), maxPercorsi)
	}
	visti := map[string]bool{}
	out := []string{}
	for _, p := range l {
		p = strings.TrimSpace(p)
		if len(p) > maxLunghezzaPath || !percorsoValido.MatchString(p) || strings.Contains(p, "..") {
			return nil, fmt.Errorf("%s: %q non e' un percorso assoluto valido (es. /openapi.json)", campo, tronca(p, 80))
		}
		if !visti[p] {
			visti[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}
