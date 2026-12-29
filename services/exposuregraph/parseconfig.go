package exposuregraph

// Decodifica e validazione della config.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// parseConfig decodifica e valida la config, rifiutando i campi sconosciuti
// e i valori fuori scala (non li riduce: un errore si vede al salvataggio).
func parseConfig(raw json.RawMessage) (impostazioni, error) {
	var c Config
	if t := bytes.TrimSpace(raw); len(t) > 0 && string(t) != "null" {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return impostazioni{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	imp := impostazioni{
		profondita: c.MaxDepth, maxPercorsi: c.MaxPaths, maxFinding: c.MaxFindings,
		ipPubblici: c.PublicIPsAreEntries == nil || *c.PublicIPsAreEntries,
		attesi:     c.ExpectedInputs,
	}
	switch strings.ToLower(strings.TrimSpace(c.Source)) {
	case "", SorgenteEntrambe:
		imp.storico, imp.run = true, true
	case SorgenteStorico:
		imp.storico = true
	case SorgenteRun:
		imp.run = true
	default:
		return imp, fmt.Errorf("source %q non valida (both, history, run)", troncato(c.Source, 30))
	}
	if len(c.WorkflowIDs) > MaxFiltri {
		return imp, fmt.Errorf("workflow_ids: al massimo %d valori", MaxFiltri)
	}
	visti := map[uint]bool{}
	for _, id := range c.WorkflowIDs {
		if id == 0 {
			return imp, fmt.Errorf("workflow_ids: 0 non è l'ID di un workflow")
		}
		if !visti[id] {
			visti[id] = true
			imp.workflow = append(imp.workflow, id)
		}
	}
	if len(imp.workflow) > 0 && !imp.storico {
		return imp, fmt.Errorf("workflow_ids vale solo per lo storico: con source run non serve")
	}
	var err error
	if imp.profondita, err = intero(c.MaxDepth, DefaultMaxDepth, 1, MaxDepth, "max_depth"); err != nil {
		return imp, err
	}
	if imp.maxPercorsi, err = intero(c.MaxPaths, DefaultMaxPaths, 1, MaxPaths, "max_paths"); err != nil {
		return imp, err
	}
	if imp.maxFinding, err = intero(c.MaxFindings, DefaultMaxFindings, 1, MaxFindings, "max_findings"); err != nil {
		return imp, err
	}
	secondi, err := intero(c.TimeoutSeconds, DefaultTimeout, 1, MaxTimeout, "timeout_seconds")
	if err != nil {
		return imp, err
	}
	imp.timeout = time.Duration(secondi) * time.Second
	imp.sogliaPivot = plugincontract.SeverityHigh
	if s := strings.ToLower(strings.TrimSpace(c.PivotSeverity)); s != "" {
		sev := plugincontract.Severity(s)
		if !sev.Valid() || sev == plugincontract.SeverityInfo {
			return imp, fmt.Errorf("pivot_severity %q non valida (low, medium, high, critical)", troncato(c.PivotSeverity, 30))
		}
		imp.sogliaPivot = sev
	}
	if imp.kindEntry, err = insieme(c.EntryKinds, DefaultEntryKinds, "entry_kinds", kebabValido); err != nil {
		return imp, err
	}
	if imp.tagEntry, err = insieme(c.EntryTags, DefaultEntryTags, "entry_tags", tagValido); err != nil {
		return imp, err
	}
	if imp.hostEntry, err = insieme(c.EntryHosts, nil, "entry_hosts", hostValido); err != nil {
		return imp, err
	}
	switch s := strings.ToLower(strings.TrimSpace(c.TargetCriticality)); s {
	case "":
		imp.critBersaglio = model.CriticalityRankOf(model.CriticalityCritical)
	case "none":
	default:
		if imp.critBersaglio = model.CriticalityRankOf(s); imp.critBersaglio <= 0 {
			return imp, fmt.Errorf("target_criticality %q non valida (low, medium, high, critical, none)", troncato(c.TargetCriticality, 30))
		}
	}
	if imp.tagBersaglio, err = insieme(c.TargetTags, DefaultTargetTags, "target_tags", tagValido); err != nil {
		return imp, err
	}
	if imp.hostBersaglio, err = insieme(c.TargetHosts, nil, "target_hosts", hostValido); err != nil {
		return imp, err
	}
	if imp.tipiBersaglio, err = insieme(c.TargetKinds, nil, "target_kinds", kebabValido); err != nil {
		return imp, err
	}
	if imp.tipiBersaglio["internet"] {
		return imp, fmt.Errorf("target_kinds: internet è l'origine dei percorsi, non un bersaglio")
	}
	if len(c.Zones) > MaxZone {
		return imp, fmt.Errorf("zones: al massimo %d zone", MaxZone)
	}
	nomi := map[string]bool{}
	for i, z := range c.Zones {
		n := strings.TrimSpace(z.Name)
		if !nomeZona.MatchString(n) {
			return imp, fmt.Errorf("zones[%d]: name %q non valido (lettere, cifre e . _ -, al massimo 64 caratteri)", i, troncato(z.Name, 30))
		}
		if nomi[strings.ToLower(n)] {
			return imp, fmt.Errorf("zones: nome %q ripetuto", n)
		}
		nomi[strings.ToLower(n)] = true
		if len(z.CIDRs) == 0 || len(z.CIDRs) > MaxCIDR {
			return imp, fmt.Errorf("zones[%d]: da 1 a %d cidrs", i, MaxCIDR)
		}
		zz := zona{nome: n}
		for _, s := range z.CIDRs {
			p, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				return imp, fmt.Errorf("zones[%d]: cidr %q non valido", i, troncato(s, 50))
			}
			zz.prefissi = append(zz.prefissi, p.Masked())
		}
		imp.zone = append(imp.zone, zz)
	}
	if c.ExpectedInputs < 0 || c.ExpectedInputs > 2 {
		return imp, fmt.Errorf("expected_inputs: fra 0 e 2")
	}
	if c.ExpectedInputs > 0 && !imp.run {
		return imp, fmt.Errorf("expected_inputs vale solo con source run o both")
	}
	return imp, nil
}
