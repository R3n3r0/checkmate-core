package main

import (
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

func (r *Regola) prepara() error {
	m := r.Match
	if len(m.Kind)+len(m.Key)+len(m.Asset)+len(m.Severity) == 0 && m.MinSeverity == "" && m.MaxSeverity == "" {
		// Una regola senza criteri varrebbe per tutto: quasi sempre un errore.
		return fmt.Errorf("match vuoto: indicare almeno uno fra kind, key, asset, severity")
	}
	for _, l := range []Lista{m.Kind, m.Key, m.Asset, m.Severity} {
		if len(l) > maxPattern {
			return fmt.Errorf("al massimo %d pattern per campo", maxPattern)
		}
		for _, p := range l {
			if p == "" || len(p) > 255 {
				return fmt.Errorf("pattern vuoto o troppo lungo")
			}
		}
	}
	for _, s := range m.Severity {
		if _, ok := findingkit.Gravita(s); !ok {
			return fmt.Errorf("match.severity %q non valida", s)
		}
	}
	for _, s := range []string{m.MinSeverity, m.MaxSeverity} {
		if _, ok := findingkit.Gravita(s); s != "" && !ok {
			return fmt.Errorf("gravità %q non valida", s)
		}
	}
	if strings.TrimSpace(r.Reason) == "" {
		return fmt.Errorf("reason obbligatorio: ogni eccezione va motivata")
	}
	if len(r.Reason) > maxLungTesto || len(r.Owner) > 200 {
		return fmt.Errorf("reason o owner troppo lunghi")
	}
	if r.Expires != "" {
		t, err := time.Parse(formatoData, strings.TrimSpace(r.Expires))
		if err != nil {
			return fmt.Errorf("expires %q: formato AAAA-MM-GG", r.Expires)
		}
		r.scade = t
	}
	switch r.Action {
	case azioneSopprimi:
		if r.scade.IsZero() {
			return fmt.Errorf("expires obbligatorio per suppress: un rischio accettato va rivisto")
		}
	case azioneGravita:
		g, ok := findingkit.Gravita(r.Severity)
		if !ok {
			return fmt.Errorf("set_severity: severity obbligatoria (info, low, medium, high, critical)")
		}
		r.gravita = g
	case azioneTag:
		if len(r.Tags) == 0 || len(r.Tags) > maxTag {
			return fmt.Errorf("tag: da 1 a %d tags", maxTag)
		}
		for _, t := range r.Tags {
			if strings.TrimSpace(t) == "" || len(t) > 64 {
				return fmt.Errorf("tag vuoto o troppo lungo")
			}
		}
	default:
		return fmt.Errorf("action %q non valida (suppress, set_severity, tag)", r.Action)
	}
	return nil
}

// scaduta dice se la regola non vale più: la data di scadenza è inclusa (una
// regola che scade il 2026-03-31 vale fino a quel giorno compreso, in UTC).
func (r Regola) scaduta(oggi time.Time) bool {
	return !r.scade.IsZero() && oggi.After(r.scade.Add(24*time.Hour-time.Nanosecond))
}

func (r Regola) vale(f plugincontract.Finding) bool {
	m := r.Match
	if !findingkit.GlobUno(m.Kind, f.Kind) || !findingkit.GlobUno(m.Key, f.Key) {
		return false
	}
	if len(m.Asset) > 0 && !findingkit.GlobUno(m.Asset, f.Asset) && !findingkit.GlobUno(m.Asset, findingkit.Host(f.Asset)) {
		return false
	}
	if len(m.Severity) > 0 {
		ok := false
		for _, s := range m.Severity {
			if g, _ := findingkit.Gravita(s); g == f.Severity {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if g, ok := findingkit.Gravita(m.MinSeverity); ok && f.Severity.Rank() < g.Rank() {
		return false
	}
	if g, ok := findingkit.Gravita(m.MaxSeverity); ok && f.Severity.Rank() > g.Rank() {
		return false
	}
	return true
}

func (r Regola) descrivi() map[string]any {
	m := map[string]any{"rule": r.indice, "action": r.Action, "reason": r.Reason}
	if r.Owner != "" {
		m["owner"] = r.Owner
	}
	if r.Expires != "" {
		m["expires"] = r.Expires
	}
	return m
}
