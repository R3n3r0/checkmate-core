package flow

import "go-va-continous-scanner/model"

// daRiusare ritorna l'esito del run precedente da riusare per il nodo, se
// c'è: il nodo era riuscito e tutti i nodi a monte sono stabili.
func (a *ambito) daRiusare(n model.Node) *NodeResult {
	if !a.radice || a.x.prev == nil {
		return nil
	}
	p, ok := a.x.prev[n.ID]
	if !ok || p.Status != model.RunSuccess || !a.tuttiStabili(a.preds[n.ID]) {
		return nil
	}
	return &p
}

// riusaCiclo dice se il ciclo si può riprendere intero dal run precedente:
// l'iteratore è stato riusato, il ciclo era completo, i nodi esterni che vi
// portano dati sono stabili e ogni collettore era riuscito.
func (a *ambito) riusaCiclo(L *ciclo) bool {
	if !a.radice || a.x.prev == nil || !a.riusato[L.iter.ID] {
		return false
	}
	if !a.x.prev[L.iter.ID].CicloCompleto || !a.tuttiStabili(L.attese) {
		return false
	}
	for _, col := range L.collettori {
		if p, ok := a.x.prev[col.ID]; !ok || p.Status != model.RunSuccess {
			return false
		}
	}
	return true
}

// rigioca riprende un ciclo completo dal run precedente: gli esiti dei giri
// tornano nel risultato come riusati, i collettori riprendono il loro output.
func (a *ambito) rigioca(L *ciclo) esito {
	es := esito{idx: L.idx, chiude: L, riusato: true, completo: true}
	for _, r := range a.x.prevCiclo {
		if !L.membri[r.NodeID] {
			continue
		}
		r.Riusato = true
		a.x.avvisa(r)
		es.voci = append(es.voci, voce{res: r, ha: true})
	}
	for _, col := range filtra(L.valle, L.collettori) {
		r := a.x.prev[col.ID]
		r.Riusato = true
		a.mu.Lock()
		a.outputs[col.ID] = r.Output
		a.activated[col.ID] = true
		a.mu.Unlock()
		a.x.avvisa(r)
		es.voci = append(es.voci, voce{res: r, ha: true})
	}
	return es
}
