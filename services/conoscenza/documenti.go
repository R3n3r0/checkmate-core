package conoscenza

import (
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/findings"
)

// documentiDelRun costruisce i documenti vettoriali del run: uno per relazione
// e uno per finding, ciascuno con la partizione (team + ingaggioID) del run. I
// DocID sono stabili e deduplicati nel lotto, così reindicizzare lo stesso
// elemento ne sostituisce la riga invece di duplicarla.
func documentiDelRun(rif RunRif, rels []findingkit.Relazione, usciteFind []findings.NodeOutput) []Documento {
	visti := map[string]bool{}
	var out []Documento
	aggiungi := func(d Documento) {
		if visti[d.ID] {
			return
		}
		visti[d.ID] = true
		d.Team, d.IngaggioID = rif.Team, rif.IngaggioID
		out = append(out, d)
	}
	for _, r := range rels {
		aggiungi(Documento{
			ID:    "rel:" + r.Src + ":" + r.Tipo + ":" + r.Dst,
			Kind:  "relation",
			Testo: testoRelazione(r),
			Metadati: map[string]string{
				"tipo": r.Tipo, "src": r.Src, "dst": r.Dst,
			},
		})
	}
	for _, f := range findings.CollectNodes(usciteFind).Findings {
		aggiungi(Documento{
			ID:    "finding:" + f.Fingerprint(),
			Kind:  "finding",
			Testo: testoFinding(f),
			Metadati: map[string]string{
				"asset": f.Asset, "kind": f.Kind, "severity": string(f.Severity),
			},
		})
	}
	return out
}

// testoRelazione rende una relazione in testo leggibile per l'indicizzazione
// (etichette e tipi dei capi, non le impronte): è contesto per la ricerca, non
// la fonte di verità. La sanitizzazione e il troncamento li fa Indicizza.
func testoRelazione(r findingkit.Relazione) string {
	src := primo(r.SrcLabel, r.Src)
	dst := primo(r.DstLabel, r.Dst)
	var b strings.Builder
	b.WriteString(src)
	if r.SrcKind != "" {
		b.WriteString(" (" + r.SrcKind + ")")
	}
	b.WriteString(" " + r.Tipo + " ")
	b.WriteString(dst)
	if r.DstKind != "" {
		b.WriteString(" (" + r.DstKind + ")")
	}
	return b.String()
}

// testoFinding rende un finding in testo per l'indicizzazione: titolo,
// dettaglio e i campi che lo collocano (asset, tipo, gravità).
func testoFinding(f plugincontract.Finding) string {
	parti := []string{f.Title}
	if f.Detail != "" {
		parti = append(parti, f.Detail)
	}
	parti = append(parti, "asset "+f.Asset, "tipo "+f.Kind, "gravità "+string(f.Severity))
	return strings.Join(parti, ". ")
}

// primo torna a se non vuoto, altrimenti b.
func primo(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
