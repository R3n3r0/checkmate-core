package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// impostazioni e' la config validata, con i default applicati.
type impostazioni struct {
	cfg          config
	severities   []string
	tags         []string
	escludiTag   []string
	ids          []string
	escludiID    []string
	template     []string
	rateLimit    int
	concorrenza  int
	timeoutReq   int
	ritentativi  int
	timeout      time.Duration
	findingCVE   bool
	conEstratti  bool
	seguiRedirct bool
}

// leggiConfig decodifica la config rifiutando i campi sconosciuti: un errore
// di battitura in "severites" non deve diventare una scansione con tutti i
// template.
func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if len(raw) == 0 || string(raw) == "null" {
		return cfg, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("config non valida: %w", err)
	}
	return cfg, nil
}

// Valida controlla la config e applica i default. Ogni valore che finira' in
// argv passa da qui.
func Valida(cfg config) (impostazioni, error) {
	imp := impostazioni{cfg: cfg, seguiRedirct: cfg.FollowRedirects, conEstratti: cfg.IncludeExtracted}

	var err error
	if imp.severities, err = elenco("severities", cfg.Severities, maxVoci, func(s string) bool { return gravitaNuclei[s] }, true); err != nil {
		return imp, err
	}
	if imp.tags, err = elenco("tags", cfg.Tags, maxVoci, tagValido.MatchString, true); err != nil {
		return imp, err
	}
	for _, t := range imp.tags {
		if contiene(esclusioniFisse, t) {
			return imp, fmt.Errorf("il tag %q e' escluso sempre: non si puo' richiedere", t)
		}
	}
	if imp.escludiTag, err = elenco("exclude_tags", cfg.ExcludeTags, maxVoci, tagValido.MatchString, true); err != nil {
		return imp, err
	}
	if imp.ids, err = elenco("template_ids", cfg.TemplateIDs, maxID, idValido.MatchString, false); err != nil {
		return imp, err
	}
	if imp.escludiID, err = elenco("exclude_template_ids", cfg.ExcludeIDs, maxID, idValido.MatchString, false); err != nil {
		return imp, err
	}
	if imp.template, err = elenco("templates", cfg.Templates, maxVoci, percorsoValido, false); err != nil {
		return imp, err
	}

	if imp.rateLimit, err = intero("rate_limit", cfg.RateLimit, rateLimitDefault, 1, rateLimitMassimo); err != nil {
		return imp, err
	}
	if imp.concorrenza, err = intero("concurrency", cfg.Concurrency, concorrenzaDefault, 1, concorrenzaMassima); err != nil {
		return imp, err
	}
	if imp.timeoutReq, err = intero("request_timeout_s", cfg.RequestTimeoutS, timeoutRichiestaS, 1, timeoutRichiestaMx); err != nil {
		return imp, err
	}
	imp.ritentativi = ritentativiDefault
	if cfg.Retries != nil {
		if *cfg.Retries < 0 || *cfg.Retries > ritentativiMassimo {
			return imp, fmt.Errorf("retries %d fuori scala (0-%d)", *cfg.Retries, ritentativiMassimo)
		}
		imp.ritentativi = *cfg.Retries
	}

	imp.timeout = timeoutDefault
	if cfg.TimeoutMs != 0 {
		imp.timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
		if imp.timeout < timeoutMinimo || imp.timeout > timeoutMassimo {
			return imp, fmt.Errorf("timeout_ms %d fuori scala (%d-%d)", cfg.TimeoutMs, timeoutMinimo.Milliseconds(), timeoutMassimo.Milliseconds())
		}
	}
	imp.findingCVE = cfg.CVEFindings == nil || *cfg.CVEFindings
	return imp, nil
}

// elenco valida una lista della config: spazi tolti, voci vuote o ripetute
// scartate, al massimo max voci, ognuna conforme a ok.
func elenco(campo string, v []string, max int, ok func(string) bool, minuscole bool) ([]string, error) {
	if len(v) > max {
		return nil, fmt.Errorf("%s: %d voci, al massimo %d", campo, len(v), max)
	}
	out := make([]string, 0, len(v))
	for _, s := range v {
		s = strings.TrimSpace(s)
		if minuscole {
			s = strings.ToLower(s)
		}
		if s == "" || contiene(out, s) {
			continue
		}
		if !ok(s) {
			return nil, fmt.Errorf("%s: valore %q non ammesso", campo, s)
		}
		out = append(out, s)
	}
	return out, nil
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

// percorsoValido ammette solo percorsi relativi dentro la directory dei
// template: segmenti di un alfabeto ristretto, niente "..", niente "/" iniziale.
func percorsoValido(p string) bool {
	if len(p) > 200 || strings.HasPrefix(p, "/") {
		return false
	}
	for _, s := range strings.Split(strings.TrimSuffix(p, "/"), "/") {
		if s == "." || s == ".." || !segmentoValido.MatchString(s) {
			return false
		}
	}
	return true
}
