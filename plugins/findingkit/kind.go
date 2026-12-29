package findingkit

import (
	"sort"

	"go-va-continous-scanner/plugincontract"
)

// Kind derivati prodotti dai plugin di analisi. Chi li riceve in ingresso li
// ignora dove serve, per non contare due volte la stessa cosa.
const (
	KindRisk        = "risk"
	KindCorrelation = "correlation"
	KindCompliance  = "compliance"
	// KindSLA è il kind del nodo sla-breaches@builtin: un finding in
	// ritardo sulla scadenza, la cui key è l'impronta del finding d'origine.
	KindSLA = "sla-breach"
	// KindRootCause è il kind di llm-root-cause: un gruppo di finding con
	// una causa radice comune, con le impronte dei membri in evidence.
	KindRootCause = "root-cause"
	// KindAttackPath è il kind di exposure-graph@builtin: un percorso
	// dall'internet a un crown jewel, con le impronte delle debolezze usate
	// in evidence.
	KindAttackPath = "attack-path"
	// KindSSVC è il kind di vuln-priority-intel: la decisione SSVC per asset
	// e CVE, con le impronte dei finding con quella CVE in evidence.
	KindSSVC = "ssvc"
	// KindRiskQuant è il kind di fair-quant: la perdita stimata di un asset.
	KindRiskQuant = "risk-quant"
	// KindFPCandidate è il kind di fp-likelihood: la proposta di falso
	// positivo per un finding d'origine.
	KindFPCandidate = "fp-candidate"
	// KindIOCMatch è il kind di cti-ioc-match: un indicatore di compromissione
	// ritrovato negli asset, con le impronte dei finding d'origine.
	KindIOCMatch = "ioc-match"
)

// kindDerivati sono tutti i kind derivati dei plugin e dei nodi inclusi:
// riassumono o valutano altri finding, le cui impronte stanno in evidence.
var kindDerivati = map[string]bool{
	KindRisk: true, KindCorrelation: true, KindCompliance: true, KindSLA: true,
	KindRootCause: true, KindAttackPath: true, KindSSVC: true, KindRiskQuant: true,
	KindFPCandidate: true, KindIOCMatch: true,
}

// KindDerivati ritorna i kind derivati, in ordine alfabetico.
func KindDerivati() []string {
	out := make([]string, 0, len(kindDerivati))
	for k := range kindDerivati {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Derivato dice se kind è un kind derivato: un nodo di analisi che lo
// ricevesse in ingresso conterebbe due volte gli stessi finding d'origine
// (docs/plugin-dev/03-findings.md, "I quattro modelli").
func Derivato(kind string) bool { return kindDerivati[kind] }

// SenzaDerivati ritorna i finding che non sono di un kind derivato.
func SenzaDerivati(fs []plugincontract.Finding) []plugincontract.Finding {
	out := make([]plugincontract.Finding, 0, len(fs))
	for _, f := range fs {
		if !kindDerivati[f.Kind] {
			out = append(out, f)
		}
	}
	return out
}

// SenzaKind toglie i finding dei kind indicati.
func SenzaKind(fs []plugincontract.Finding, kinds ...string) []plugincontract.Finding {
	out := make([]plugincontract.Finding, 0, len(fs))
	for _, f := range fs {
		escluso := false
		for _, k := range kinds {
			if f.Kind == k {
				escluso = true
				break
			}
		}
		if !escluso {
			out = append(out, f)
		}
	}
	return out
}
