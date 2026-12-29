// Package report compone il report dei finding in PDF e in HTML a partire
// da findings.ReportData. Tutto il testo arriva dai plugin, cioè da banner,
// header e certificati scritti da chi è stato scansionato: nell'HTML passa da
// html/template, nel PDF viene ripulito dai caratteri di controllo.
package report

import (
	"fmt"
	"sort"

	"go-va-continous-scanner/services/findings"
)

// Build compone il contenuto del report. I finding sono raggruppati per
// host, non per asset: 127.0.0.1 e http://127.0.0.1:8080/ finiscono nello
// stesso gruppo e ogni finding mostra il suo asset. Gli host seguono l'ordine
// della tabella (dal più a rischio), i finding di ogni host quello della lista
// (dal più grave e dal visto più di recente).
func Build(data *findings.ReportData, title string) *Report {
	r := &Report{
		Title:            NormalizeTitle(title),
		GeneratedAt:      formatTime(data.GeneratedAt),
		Filters:          describeFilter(data),
		Total:            data.Total,
		Shown:            len(data.Findings),
		Truncated:        data.Truncated(),
		AssetsTotal:      data.AssetsTotal,
		AssetsShown:      len(data.Assets),
		EndpointsTotal:   data.EndpointsTotal,
		NewLastWeek:      data.NewLastWeek,
		ResolvedLastWeek: data.ResolvedLastWeek,
	}
	for _, s := range findings.Severities {
		r.Severities = append(r.Severities, SeverityCount{Severity: string(s), Label: SeverityLabel(string(s)), N: data.BySeverity[string(s)]})
	}

	order := make(map[string]int, len(data.Assets))
	for i, a := range data.Assets {
		order[a.Asset] = i
		r.Assets = append(r.Assets, AssetRow{Asset: hostLabel(a.Asset), Count: a.Open, Endpoints: a.Endpoints,
			MaxSeverity: a.MaxSeverity, MaxLabel: SeverityLabel(a.MaxSeverity), HostMeta: ownerOf(a.Owner, a.Tags, a.Criticality)})
	}
	// Gli host fuori dalla tabella (troncata) vanno in fondo, nell'ordine
	// in cui compaiono.
	type group struct {
		rank int
		g    AssetGroup
	}
	var groups []*group
	byHost := map[string]*group{}
	for _, d := range data.Findings {
		g, ok := byHost[d.Host]
		if !ok {
			rank, known := order[d.Host]
			if !known {
				rank = len(order) + len(groups)
			}
			// I metadati sono dell'host: ogni suo finding porta gli stessi.
			g = &group{rank: rank, g: AssetGroup{Asset: hostLabel(d.Host), HostMeta: ownerOf(d.Owner, d.Tags, d.Criticality)}}
			byHost[d.Host] = g
			groups = append(groups, g)
		}
		g.g.Findings = append(g.g.Findings, toItem(d))
	}
	sort.SliceStable(groups, func(a, b int) bool { return groups[a].rank < groups[b].rank })
	for _, g := range groups {
		r.Groups = append(r.Groups, g.g)
	}

	for _, s := range data.Sources {
		src := Source{Findings: s.Findings, Workflow: fmt.Sprintf("#%d", s.WorkflowID)}
		if s.WorkflowName != "" {
			src.Workflow += " " + oneLine(s.WorkflowName)
		}
		switch {
		case s.NodeID == 0:
			src.Node, src.Plugin = "—", "nodo non registrato (finding salvati prima del tracciamento dei nodi)"
		case s.Missing:
			src.Node, src.Plugin = fmt.Sprintf("#%d", s.NodeID), "nodo non più presente nel workflow"
		default:
			src.Node, src.Plugin = fmt.Sprintf("#%d %s", s.NodeID, oneLine(s.NodeName)), oneLine(s.PluginID)
		}
		r.Sources = append(r.Sources, src)
	}
	return r
}

// TruncationNote è l'avviso del report troncato, vuoto se non lo è.
func (r *Report) TruncationNote() string {
	if !r.Truncated {
		return ""
	}
	return fmt.Sprintf("Report troncato: sono mostrati i %d finding più gravi su %d. Restringi i filtri o usa l'export CSV per l'elenco completo.",
		r.Shown, r.Total)
}

// AssetsNote è l'avviso della tabella degli host troncata, vuoto se non lo è.
func (r *Report) AssetsNote() string {
	if int64(r.AssetsShown) >= r.AssetsTotal {
		return ""
	}
	return fmt.Sprintf("Tabella troncata: sono mostrati %d host su %d.", r.AssetsShown, r.AssetsTotal)
}

// Methodology è il testo introduttivo dell'appendice.
const Methodology = "I finding sono prodotti dai plugin eseguiti nei workflow di checkmate, a richiesta o dai trigger cron. " +
	"Un finding è identificato da workflow, asset, tipo e chiave: viene aperto la prima volta che un plugin lo riporta, " +
	"aggiornato a ogni run che lo riporta di nuovo e risolto quando un run riuscito del nodo che lo aveva trovato non lo riporta più. " +
	"Un run fallito non risolve nulla. La tabella elenca, per ogni workflow, i nodi (istanze di plugin) che hanno prodotto i finding di questo report."
