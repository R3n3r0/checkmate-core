package exposuregraph

import (
	"encoding/json"
	"fmt"
	"sort"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/findings"
)

// Lunghezze dei testi del finding: le etichette nel titolo, il dettaglio.
const (
	maxEtichettaTitolo = 120
	maxDettaglio       = 4000
)

// uscita compone le porte e il render del nodo.
func uscita(g *grafo, imp impostazioni, d *dati, es esitoRicerca) plugincontract.Output {
	ps := es.percorsi
	sort.SliceStable(ps, func(i, j int) bool {
		if ps[i].sev.Rank() != ps[j].sev.Rank() {
			return ps[i].sev.Rank() > ps[j].sev.Rank()
		}
		if len(ps[i].archi) != len(ps[j].archi) {
			return len(ps[i].archi) < len(ps[j].archi)
		}
		return ps[i].chiave() < ps[j].chiave()
	})
	if es.troncato {
		d.avvisa(fmt.Sprintf("più di %d percorsi: findings non emessa, i percorsi già aperti restano aperti. Alza max_paths o restringi bersagli ed entry point", imp.maxPercorsi))
		d.incompleto = true
	}

	perGravita := map[string]int{}
	for _, s := range findings.Severities {
		perGravita[string(s)] = 0
	}
	fs := make([]plugincontract.Finding, 0, len(ps))
	elenco := make([]any, 0, len(ps))
	righe := []findingkit.Relazione{}
	visti := map[string]bool{}
	for _, p := range ps {
		f := findingDi(g, p)
		fs = append(fs, f)
		perGravita[string(p.sev)]++
		elenco = append(elenco, map[string]any{
			"fingerprint": f.Fingerprint(), "asset": f.Asset, "key": f.Key, "severity": string(p.sev), "title": f.Title,
			"entry": f.Evidence["entry"], "target": f.Evidence["target"], "hops": f.Evidence["hops"],
			"length": len(p.archi), "members": f.Evidence["members"],
		})
		for _, r := range relazioniDi(g, p) {
			// I percorsi condividono archi (lo stesso entry point): uno solo
			// per il render.
			if !visti[r.Chiave()] {
				visti[r.Chiave()] = true
				righe = append(righe, r)
			}
		}
	}
	if len(ps) == 0 {
		righe = panoramica(g)
	}
	render := findingkit.RenderGrafo(righe)
	var grafoPorta any
	_ = json.Unmarshal(render, &grafoPorta)

	nodiPerTipo := map[string]int{}
	for _, n := range g.nodi {
		nodiPerTipo[n.kind]++
	}
	sommario := map[string]any{
		"nodes": len(g.nodi), "edges": g.archi, "nodes_by_kind": nodiPerTipo,
		"entry_points": es.entry, "targets": es.bersagli,
		"paths": len(ps), "by_severity": perGravita,
		"truncated": es.troncato, "timed_out": es.scaduto,
		"findings_emitted": !d.incompleto,
		"sources": map[string]any{
			"history": imp.storico, "run": imp.run, "inputs": d.ingressi,
			"findings_run": d.findRun, "findings_history": d.findStorico,
			"relations_run": d.relRun, "relations_history": d.relStorico,
		},
		"max_depth": imp.profondita, "max_paths": imp.maxPercorsi, "pivot_severity": string(imp.sogliaPivot),
	}
	if es.bersagli == 0 {
		d.avvisa("nessun bersaglio: assegna la criticità o il tag crown-jewel agli host nella pagina Asset, oppure indica target_hosts o target_kinds")
	}
	if es.entry == 0 {
		d.avvisa("nessun entry point: nessun host con un finding di entry_kinds, un tag di entry_tags, un IP pubblico o una relazione da internet")
	}
	if len(d.avvisi) > 0 {
		sommario["warnings"] = d.avvisi
	}
	dati := map[string]any{PortResult: sommario, PortPaths: elenco, PortGraph: grafoPorta}
	if !d.incompleto {
		// owner, tags e criticality del bersaglio per instradare a valle,
		// come sla-breaches: l'ingest li ignora, l'impronta non cambia.
		lista := plugincontract.FindingsData(fs)
		for i, p := range ps {
			b := p.bersaglio()
			findings.CampiAsset(lista[i].(map[string]any), b.owner, b.tags, b.criticita)
		}
		dati[plugincontract.FindingsPort] = lista
	}
	return plugincontract.Output{Data: dati, Render: render}
}
