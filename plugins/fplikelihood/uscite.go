package main

import (
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/findingkit"
)

// rigaValutazione e' la riga di assessments.
func rigaValutazione(v *Valutazione) map[string]any {
	c := v.Contesto
	riga := map[string]any{
		"fingerprint": v.Finding.Fingerprint(), "asset": v.Finding.Asset, "kind": v.Finding.Kind, "key": v.Finding.Key,
		"severity": string(v.Finding.Severity), "cves": v.CVE, "verdict": v.Esito, "reason": findingkit.Tronca(v.Motivo, maxMotivo),
		"distro": c.Distro.String(), "distro_source": c.OrigineDistro, "installed": c.Installata, "version_source": c.OrigineVersione,
		"source": v.Fonte,
	}
	if v.Probabilita >= 0 {
		riga["likelihood"] = v.Probabilita
		riga["confidence"] = v.Confidenza
	}
	if len(c.Pacchetti) > 0 {
		riga["package"] = c.Pacchetti[0]
	}
	for _, e := range v.PerCVE {
		if e.Pacchetto != "" {
			riga["package"] = e.Pacchetto
		}
		if e.Fix != "" {
			riga["fixed_version"] = e.Fix
			break
		}
	}
	if len(v.PerCVE) > 0 {
		riga["per_cve"] = v.PerCVE
	}
	if len(c.Note) > 0 {
		riga["notes"] = c.Note
	}
	return riga
}

// motivoProposta e' il testo da usare come motivo del triage: entro il
// limite dell'host (1000 caratteri), con la fonte e i numeri che servono a
// verificarlo.
func motivoProposta(v *Valutazione) string {
	s := fmt.Sprintf("Proposto da fp-likelihood (probabilità %.2f, %s): %s", v.Probabilita, v.Confidenza, v.Motivo)
	return findingkit.Tronca(s, maxMotivo)
}

func riferimenti(v *Valutazione) []string {
	var out []string
	for _, c := range v.CVE {
		if u := riferimento(v.Fonte, c); u != "" && len(out) < enrich.MaxRiferimenti {
			out = append(out, u)
		}
	}
	return out
}

// proposta e' l'elemento di proposals.
func proposta(v *Valutazione) map[string]any {
	return map[string]any{
		"fingerprint": v.Finding.Fingerprint(), "asset": v.Finding.Asset, "kind": v.Finding.Kind, "key": v.Finding.Key,
		"severity": string(v.Finding.Severity), "proposed_state": statoProposto, "reason": motivoProposta(v),
		"likelihood": v.Probabilita, "confidence": v.Confidenza, "verdict": v.Esito, "source": v.Fonte,
		"distro": v.Contesto.Distro.String(), "references": riferimenti(v),
	}
}

// chiaveCandidato e' "<kind>/<key>" del finding d'origine: stabile finche'
// lo e' quella dello scanner. Una key d'origine molto lunga si accorcia con
// l'impronta, che resta univoca.
func chiaveCandidato(f plugincontract.Finding) string {
	k := f.Kind + "/" + f.Key
	if len(k) > maxChiaveOrig {
		return f.Kind + "/" + f.Fingerprint()
	}
	return k
}

// candidato e' il finding fp-candidate di una proposta. Il titolo non
// contiene la probabilita': cambierebbe a ogni revisione della scala e il
// finding risulterebbe "cambiato".
func candidato(v *Valutazione) plugincontract.Finding {
	f := v.Finding
	c := v.Contesto
	esito := "corretto dalla distribuzione"
	if v.Esito == esitoNonAffetto {
		esito = "non affetto secondo la distribuzione"
	}
	ev := map[string]any{
		"origin_fingerprint": f.Fingerprint(), "members": []string{f.Fingerprint()},
		"origin_kind": f.Kind, "origin_key": f.Key, "origin_severity": string(f.Severity),
		"verdict": v.Esito, "likelihood": v.Probabilita, "confidence": v.Confidenza,
		"cves": v.CVE, "distro": c.Distro.String(), "distro_source": c.OrigineDistro,
		"installed": c.Installata, "version_source": c.OrigineVersione, "source": v.Fonte,
		"proposed_triage": statoProposto, "proposed_reason": motivoProposta(v), "per_cve": v.PerCVE,
	}
	if len(c.Pacchetti) > 0 {
		ev["package"] = c.Pacchetti[0]
	}
	for _, e := range v.PerCVE {
		if e.Pacchetto != "" {
			ev["package"] = e.Pacchetto
			break
		}
	}
	return plugincontract.Finding{
		Asset: f.Asset, Kind: kindCandidato, Key: chiaveCandidato(f), Severity: plugincontract.SeverityInfo,
		Title: findingkit.Tronca(fmt.Sprintf("Probabile falso positivo (%s): %s %s", esito, f.Kind, f.Key), 300),
		Detail: findingkit.Tronca(v.Motivo, maxMotivo) + "\n\nÈ una proposta: il finding d'origine resta aperto e notificato. " +
			"Se la verifica la conferma, segna il finding d'origine come falso positivo dalla pagina Finding (impronta " + f.Fingerprint() + ").",
		Port: f.Port, Protocol: f.Protocol, Evidence: ev, References: riferimenti(v),
	}
}
