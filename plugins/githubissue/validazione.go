package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
)

type impostazioni struct {
	config
	base      string
	host      string
	soglia    plugincontract.Severity
	tentativi int
	timeout   time.Duration
}

func leggiConfig(raw json.RawMessage) (impostazioni, error) {
	var imp impostazioni
	if err := consegna.LeggiConfig(raw, &imp.config); err != nil {
		return imp, err
	}
	c := &imp.config
	if strings.TrimSpace(c.BaseURL) == "" {
		c.BaseURL = baseDefault
	}
	u, err := consegna.BaseURL("base_url", c.BaseURL, c.PermettiHTTP)
	if err != nil {
		return imp, err
	}
	imp.base, imp.host = u.String(), u.Hostname()
	if err := consegna.HostAmmesso(EnvHostAmmessi, imp.host); err != nil {
		return imp, err
	}
	c.Owner, c.Repo = strings.TrimSpace(c.Owner), strings.TrimSpace(c.Repo)
	for campo, v := range map[string]string{"owner": c.Owner, "repo": c.Repo} {
		if !nomeRepo.MatchString(v) || v == "." || v == ".." {
			return imp, fmt.Errorf("%s mancante o non valido (lettere, cifre, '.', '_', '-')", campo)
		}
	}
	if n := strings.TrimSpace(c.TokenEnv); n == "" || !consegna.NomeVariabileValido(n) {
		return imp, fmt.Errorf("token_env deve essere il nome della variabile d'ambiente con il token")
	}
	if imp.soglia, err = consegna.Soglia(c.Soglia, plugincontract.SeverityMedium); err != nil {
		return imp, err
	}
	if len(c.Etichette) > maxEtichette {
		return imp, fmt.Errorf("labels: al massimo %d etichette", maxEtichette)
	}
	for _, l := range c.Etichette {
		if len(l) > 50 || strings.ContainsAny(l, ",\r\n") {
			return imp, fmt.Errorf("labels: %q non valida (al massimo 50 caratteri, niente virgole)", consegna.Tronca(l, 40))
		}
		if strings.HasPrefix(strings.ToLower(l), "checkmate-") {
			return imp, fmt.Errorf("labels: il prefisso checkmate- e' riservato alla deduplicazione")
		}
	}
	switch c.Dedupe = strings.ToLower(strings.TrimSpace(c.Dedupe)); c.Dedupe {
	case "":
		c.Dedupe = "label"
	case "label", "marker":
	default:
		return imp, fmt.Errorf("dedupe %q non valido (label o marker)", c.Dedupe)
	}
	switch c.SeEsiste = strings.ToLower(strings.TrimSpace(c.SeEsiste)); c.SeEsiste {
	case "":
		c.SeEsiste = "update"
	case "update", "comment", "skip":
	default:
		return imp, fmt.Errorf("on_existing %q non valido (update, comment o skip)", c.SeEsiste)
	}
	switch c.SeChiuso = strings.ToLower(strings.TrimSpace(c.SeChiuso)); c.SeChiuso {
	case "":
		c.SeChiuso = "skip"
	case "skip", "reopen", "create":
	default:
		return imp, fmt.Errorf("on_closed %q non valido (skip, reopen o create)", c.SeChiuso)
	}
	if c.MaxIssue == 0 {
		c.MaxIssue = maxIssueDefault
	}
	if c.MaxIssue < 1 || c.MaxIssue > maxIssueMassimo {
		return imp, fmt.Errorf("max_issues %d fuori scala (1-%d)", c.MaxIssue, maxIssueMassimo)
	}
	if c.MaxFinding == 0 {
		c.MaxFinding = maxFindingDefault
	}
	if c.MaxFinding < 1 || c.MaxFinding > maxFindingMassimo {
		return imp, fmt.Errorf("max_findings %d fuori scala (1-%d)", c.MaxFinding, maxFindingMassimo)
	}
	r := ritentiDefault
	if c.Ritenti != nil {
		r = *c.Ritenti
	}
	if r < 0 || r > ritentiMassimo {
		return imp, fmt.Errorf("retries %d fuori scala (0-%d)", r, ritentiMassimo)
	}
	imp.tentativi = r + 1
	imp.timeout = timeoutDefault
	if c.TimeoutMs != 0 {
		imp.timeout = time.Duration(c.TimeoutMs) * time.Millisecond
	}
	if imp.timeout <= 0 || imp.timeout > timeoutMassimo {
		return imp, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", c.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	return imp, nil
}
