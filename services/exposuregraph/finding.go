package exposuregraph

// Dai percorsi ai finding attack-path e al render del grafo.

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// etichettaDi è l'etichetta di un nodo per i testi: accorciata e su una riga.
func etichettaDi(n *nodo) string {
	return findingkit.Tronca(strings.Join(strings.Fields(n.label), " "), maxEtichettaTitolo)
}

func capo(n *nodo) map[string]any {
	m := map[string]any{"fingerprint": n.id, "label": n.label, "kind": n.kind}
	if n.host != "" {
		m["host"] = n.host
	}
	return m
}

// findingDi trasforma un percorso nel finding attack-path. Titolo e chiave
// dipendono solo dai due capi: i passi intermedi possono cambiare da un run
// all'altro (un altro percorso più corto) senza che il finding risulti
// cambiato; i passi stanno nel dettaglio e nell'evidence.
func findingDi(g *grafo, p percorso) plugincontract.Finding {
	e, b := p.entry(), p.bersaglio()
	asset := b.host
	if asset == "" {
		asset = findingkit.Tronca(b.label, 250)
	}
	titolo := fmt.Sprintf("Percorso d'attacco dall'internet a %s via %s", etichettaDi(b), etichettaDi(e))
	if e.id == b.id {
		titolo = fmt.Sprintf("Crown jewel %s esposto all'internet con debolezze", etichettaDi(b))
	}
	passi := []any{map[string]any{"from": g.radice, "from_label": "internet", "to": e.id, "to_label": e.label, "type": findingkit.RelEspone}}
	catena := []string{"internet", etichettaDi(e)}
	for _, a := range p.archi {
		da, verso := g.nodi[a.da], g.nodi[a.a]
		passi = append(passi, map[string]any{"from": a.da, "from_label": da.label, "to": a.a, "to_label": verso.label, "type": a.tipo})
		catena = append(catena, fmt.Sprintf("(%s) %s", a.tipo, etichettaDi(verso)))
	}
	membri := make([]any, 0, len(p.abilitanti))
	deboli := make([]any, 0, len(p.abilitanti))
	descr := make([]string, 0, len(p.abilitanti))
	for _, v := range p.abilitanti {
		membri = append(membri, v.fp)
		deboli = append(deboli, map[string]any{"fingerprint": v.fp, "asset": v.asset, "kind": v.kind, "key": v.key, "severity": string(v.sev), "title": v.titolo})
		descr = append(descr, fmt.Sprintf("%s %s (%s) su %s", v.kind, v.key, v.sev, v.asset))
	}
	dettaglio := "Percorso: " + strings.Join(catena, " → ") + "."
	if len(descr) > 0 {
		dettaglio += " Debolezze usate: " + strings.Join(descr, "; ") + "."
	} else {
		dettaglio += " Il bersaglio si raggiunge con un arco di controllo dall'internet, senza bisogno di debolezze."
	}
	dettaglio += " Entry point per " + e.motivoEntry + ", bersaglio per " + b.motivoBers + "."
	tgt := capo(b)
	tgt["reason"] = b.motivoBers
	if b.criticita != "" {
		tgt["criticality"] = b.criticita
	}
	ent := capo(e)
	ent["reason"] = e.motivoEntry
	f := plugincontract.Finding{
		Asset: asset, Kind: KindPercorso, Key: e.id + "/" + b.id,
		Severity: p.sev, Title: titolo, Detail: findingkit.Tronca(dettaglio, maxDettaglio),
		Evidence: map[string]any{
			"entry": ent, "target": tgt, "hops": passi, "length": len(p.archi),
			"members": membri, "weaknesses": deboli,
		},
	}
	f.Normalize()
	return f
}

// relazioniDi sono gli archi del percorso come relazioni, per il render.
func relazioniDi(g *grafo, p percorso) []findingkit.Relazione {
	e := p.entry()
	out := []findingkit.Relazione{{Src: g.radice, Dst: e.id, Tipo: findingkit.RelEspone,
		SrcLabel: "internet", SrcKind: findingkit.TipoInternet, DstLabel: e.label, DstKind: e.kind}}
	for _, a := range p.archi {
		da, verso := g.nodi[a.da], g.nodi[a.a]
		out = append(out, findingkit.Relazione{Src: a.da, Dst: a.a, Tipo: a.tipo,
			SrcLabel: da.label, SrcKind: da.kind, DstLabel: verso.label, DstKind: verso.kind})
	}
	return out
}

// panoramica è il render quando non ci sono percorsi: gli archi che partono
// dall'internet e quelli dei suoi vicini, fino ai tetti della console.
func panoramica(g *grafo) []findingkit.Relazione {
	out := []findingkit.Relazione{}
	visti := map[string]bool{g.radice: true}
	livello := []string{g.radice}
	for prof := 0; prof < 2 && len(livello) > 0 && len(out) < findingkit.MaxArchiGrafo; prof++ {
		prossimo := []string{}
		for _, id := range livello {
			for _, a := range g.uscenti[id] {
				if len(out) >= findingkit.MaxArchiGrafo {
					break
				}
				da, verso := g.nodi[a.da], g.nodi[a.a]
				out = append(out, findingkit.Relazione{Src: a.da, Dst: a.a, Tipo: a.tipo,
					SrcLabel: da.label, SrcKind: da.kind, DstLabel: verso.label, DstKind: verso.kind})
				if !visti[a.a] {
					visti[a.a] = true
					prossimo = append(prossimo, a.a)
				}
			}
		}
		livello = prossimo
	}
	return out
}
