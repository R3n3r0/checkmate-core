package flow

import (
	"context"
	"go-va-continous-scanner/model"
)

// esegui coordina l'ambito fino in fondo e ritorna le voci in ordine
// topologico. All'uscita nessun compito dell'ambito è più in corso.
func (a *ambito) esegui(ctx context.Context) []voce {
	ch := make(chan esito)
	inVolo := 0
	for {
		if !a.fermo && a.fr.attivo() {
			a.fermo = true
		}
		if !a.fermo && ctx.Err() != nil {
			if a.restaDaFare() {
				a.coda = append(a.coda, voce{err: ctx.Err()})
			}
			a.fermo = true
		}
		if !a.fermo {
			if a.x.seq {
				if pronti := a.pronti(1, 0); len(pronti) > 0 {
					a.gestisci(pronti[0](ctx))
					continue
				}
			} else {
				for _, avvia := range a.pronti(len(a.nodi)+1, inVolo) {
					inVolo++
					go func() { ch <- avvia(ctx) }()
				}
			}
		}
		if inVolo == 0 {
			break
		}
		a.gestisci(<-ch)
		inVolo--
	}

	var out []voce
	for _, s := range a.slot {
		out = append(out, s...)
	}
	return append(out, a.coda...)
}

// restaDaFare dice se c'è ancora qualcosa che l'ambito non ha avviato.
func (a *ambito) restaDaFare() bool {
	for _, n := range a.nodi {
		if !a.avviato[n.ID] && !a.finito[n.ID] && a.assorbito[n.ID] == 0 {
			return true
		}
	}
	for _, cc := range a.cicli {
		for _, L := range cc {
			if !L.avviato {
				return true
			}
		}
	}
	return false
}

func (a *ambito) tuttiFiniti(ids []uint) bool {
	for _, id := range ids {
		if !a.finito[id] {
			return false
		}
	}
	return true
}

func (a *ambito) tuttiStabili(ids []uint) bool {
	for _, id := range ids {
		if !a.stabile[id] {
			return false
		}
	}
	return true
}

// èBarriera dice se il nodo va eseguito per ultimo (Opzioni.Barriera). Vale
// solo nell'ambito principale: dentro un ciclo il nodo fallisce (compitoNodo).
func (a *ambito) èBarriera(n model.Node) bool {
	return a.radice && a.x.barriera != nil && a.x.barriera(n)
}

// gestisci registra l'esito di un compito.
func (a *ambito) gestisci(es esito) {
	if L := es.chiude; L != nil {
		a.slot[L.idx] = append(a.slot[L.idx], es.voci...)
		// La prima voce della posizione è quella dell'iteratore.
		if s := a.slot[L.idx]; len(s) > 0 && s[0].ha {
			s[0].res.CicloCompleto = es.completo
		}
		for id := range L.membri {
			a.assorbito[id]--
			if a.assorbito[id] == 0 {
				a.finito[id] = true
			}
		}
		if es.attesa {
			a.attesa = true
		}
		if a.stabile != nil {
			for _, col := range L.collettori {
				a.stabile[col.ID] = es.riusato
			}
		}
		return
	}

	a.finito[es.nodo] = true
	a.slot[es.idx] = append(a.slot[es.idx], es.voci...)
	if es.fallito {
		a.fermo = true
		a.fr.tirato.Store(true)
	}
	if es.riusato {
		a.riusato[es.nodo] = true
	}
	if es.attesa {
		a.attesa = true
	}
	if a.stabile != nil {
		// Un nodo saltato con tutti gli ingressi stabili verrebbe saltato
		// anche nel run precedente: è stabile anche lui.
		a.stabile[es.nodo] = es.riusato || (es.saltato && a.tuttiStabili(a.preds[es.nodo]))
	}
	if L := es.ciclo; L != nil {
		for id := range L.membri {
			a.assorbito[id]++
		}
		a.cicli[L.idx] = append(a.cicli[L.idx], L)
	}
}
