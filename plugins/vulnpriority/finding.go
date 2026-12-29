package main

import (
	"fmt"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// evidenza e' l'evidence comune al finding ssvc e ai membri arricchiti.
func (d Decisione) evidenza() map[string]any {
	ev := map[string]any{
		"decision":            d.Val.Decisione,
		"mission_wellbeing":   d.Val.Missione,
		"mission_source":      d.Val.FonteMissione,
		"ransomware":          d.Ransomware,
		"cisa_kev":            d.CISAKEV,
		"vulncheck_kev":       d.VulnCheck,
		"cves":                []string{d.Gruppo.CVE},
		"exploitation_source": d.Val.FonteSfruttamento,
	}
	if d.Val.Sfruttamento != "" {
		ev["exploitation"] = d.Val.Sfruttamento
	}
	if d.Punti != nil {
		ev["automatable"] = d.Val.Automatizzabile
		ev["technical_impact"] = d.Val.Impatto
		ev["adp_exploitation"] = d.Punti.Exploitation
		if d.Punti.Versione != "" {
			ev["ssvc_version"] = d.Punti.Versione
		}
		if d.Punti.Data != "" {
			ev["ssvc_timestamp"] = d.Punti.Data
		}
	} else {
		ev["adp"] = false
	}
	if d.VulnCheck {
		ev["attribution"] = AttribuzioneVulnCheck
	}
	return ev
}

// Finding costruisce il finding ssvc della decisione.
func (d Decisione) Finding() plugincontract.Finding {
	g := d.Gruppo
	membri := make([]string, 0, len(g.Membri))
	for _, m := range g.Membri {
		membri = append(membri, m.Fingerprint())
	}
	sort.Strings(membri)
	ev := d.evidenza()
	if len(membri) > maxMembri {
		ev["members"] = membri[:maxMembri]
		ev["members_truncated"] = true
	} else {
		ev["members"] = membri
	}
	ev["member_count"] = len(g.Membri)

	var elenco []string
	for i, m := range g.Membri {
		if i >= maxDettaglio {
			elenco = append(elenco, fmt.Sprintf("altri %d", len(g.Membri)-i))
			break
		}
		elenco = append(elenco, fmt.Sprintf("%s %s (%s)", m.Kind, m.Key, m.Severity))
	}
	punti := "punti SSVC della CISA non disponibili"
	if d.Punti != nil {
		punti = fmt.Sprintf("Exploitation %s, Automatable %s, Technical Impact %s", d.Val.Sfruttamento, d.Val.Automatizzabile, d.Val.Impatto)
	}
	dettaglio := fmt.Sprintf("Decisione SSVC (albero CISA) %s per %s su %s: %s, Mission & Well-being %s (%s).",
		etichettaDecisione[d.Val.Decisione], g.CVE, g.Asset, punti, d.Val.Missione, d.Val.FonteMissione)
	switch d.Val.Decisione {
	case decAct:
		dettaglio += " Act: intervenire subito, con priorità massima."
	case decAttend:
		dettaglio += " Attend: intervenire prima della normale finestra di aggiornamento."
	case decTrackStar:
		dettaglio += " Track*: seguire da vicino, la situazione può cambiare."
	}
	if d.Ransomware {
		dettaglio += " La CVE è usata in campagne ransomware note."
	}
	dettaglio += " Membri: " + strings.Join(elenco, "; ") + "."
	rif := []string{riferimentoSSVC, "https://github.com/cisagov/vulnrichment"}
	if d.CISAKEV {
		rif = append(rif, riferimentoKEV)
	}
	if d.VulnCheck {
		dettaglio += " " + AttribuzioneVulnCheck + "."
		rif = append(rif, riferimentoVulnCheck)
	}
	f := plugincontract.Finding{
		Asset: g.Asset, Kind: KindSSVC, Key: g.CVE, Severity: d.Gravita,
		Title:      findingkit.Tronca(fmt.Sprintf("SSVC %s: %s su %s", etichettaDecisione[d.Val.Decisione], g.CVE, g.Asset), 400),
		Detail:     findingkit.Tronca(dettaglio, 8000),
		Evidence:   ev,
		References: rif,
	}
	for _, m := range g.Membri {
		if m.Port > 0 {
			f.Port, f.Protocol = m.Port, m.Protocol
			break
		}
	}
	return f
}
