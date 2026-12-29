package exposuregraph

import (
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// debole decide se una voce pesa come debolezza: sopra la soglia di pivot e non
// soppressa dal triage.
func debole(imp impostazioni, d *dati, v *voce) bool {
	return v.sev.Rank() >= imp.sogliaPivot.Rank() && !d.soppressi[v.fp]
}

// aggiungiFindingDiHost porta nel grafo gli host e i servizi dei finding.
func aggiungiFindingDiHost(g *grafo, imp impostazioni, d *dati) {
	for _, fp := range d.ordine {
		v := d.finding[fp]
		if v.host == "" {
			continue
		}
		a := g.asset(v.host)
		if imp.kindEntry[v.kind] && !a.entry {
			a.entry, a.motivoEntry = true, "finding "+v.kind
		}
		// Una debolezza di un servizio dell'host è dell'host: chi compromette
		// il servizio è sulla macchina. Niente nodi per i servizi, che
		// costerebbero due passi di max_depth per ogni host attraversato.
		if debole(imp, d, v) {
			aggiungiDebole(a, v)
		}
	}
}

// aggiungiRelazioni collega i nodi secondo le relazioni raccolte. Un capo di
// tipo asset con l'asset di un finding come etichetta (https://shop.example.com)
// si unisce al nodo del suo host; un capo di tipo internet è l'origine.
func aggiungiRelazioni(g *grafo, imp impostazioni, d *dati) {
	alias := func(id, label, kind string) (string, *nodo) {
		switch kind {
		case findingkit.TipoInternet:
			return g.radice, g.nodi[g.radice]
		case tipoAsset:
			if h := plugincontract.HostOf(label); h != "" && findingkit.ImprontaEntita(tipoAsset, label) == id {
				n := g.asset(h)
				return n.id, n
			}
		}
		return id, g.nodo(id, label, kind)
	}
	type eredita struct{ da, a string }
	var immagini []eredita
	for _, r := range d.relazioni {
		if r.Tipo == findingkit.RelHaFinding {
			v, ok := d.finding[r.Dst]
			if !ok {
				continue
			}
			_, n := alias(r.Src, r.SrcLabel, r.SrcKind)
			if imp.kindEntry[v.kind] && !n.entry && n.id != g.radice {
				n.entry, n.motivoEntry = true, "finding "+v.kind
			}
			if debole(imp, d, v) && n.id != g.radice {
				aggiungiDebole(n, v)
			}
			continue
		}
		da, _ := alias(r.Src, r.SrcLabel, r.SrcKind)
		a, na := alias(r.Dst, r.DstLabel, r.DstKind)
		if a == g.radice {
			continue
		}
		switch r.Tipo {
		case findingkit.RelEsegue:
			// Un workload eredita le debolezze dell'immagine che esegue: non
			// è un passo, è la stessa cosa vista da due inventari.
			immagini = append(immagini, eredita{da: da, a: a})
			continue
		case findingkit.RelMembro:
			// Dal membro compromesso al gruppo, e dal gruppo agli altri
			// membri: un segmento piatto.
			g.collega(da, a, r.Tipo, true)
			g.collega(a, da, r.Tipo, false)
			continue
		}
		if da == g.radice && !na.entry {
			na.entry, na.motivoEntry = true, "relazione "+r.Tipo+" da internet"
		}
		g.collega(da, a, r.Tipo, diPivot(r.Tipo))
	}
	for _, e := range immagini {
		w, img := g.nodi[e.da], g.nodi[e.a]
		if w == nil || img == nil || w.id == g.radice {
			continue
		}
		for _, v := range img.deboli {
			aggiungiDebole(w, v)
		}
	}
}
