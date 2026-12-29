package flow

import "context"

// pronti marca come avviati e ritorna, in ordine topologico, al massimo max
// compiti che possono partire. inVolo sono i compiti dell'ambito in corso:
// i nodi barriera partono solo quando non ce n'è nessuno e non c'è
// nient'altro da avviare.
func (a *ambito) pronti(max, inVolo int) []func(context.Context) esito {
	out := a.prontiNormali(max)
	if len(out) > 0 || inVolo > 0 || a.x.barriera == nil || !a.radice || a.attesa {
		return out
	}
	for i, n := range a.nodi {
		if len(out) >= max {
			break
		}
		if !a.èBarriera(n) || a.avviato[n.ID] || a.finito[n.ID] || a.assorbito[n.ID] > 0 || !a.tuttiFiniti(a.preds[n.ID]) {
			continue
		}
		a.avviato[n.ID] = true
		compito := a.compitoNodo(i, n, a.daRiusare(n))
		if a.x.primaFase != nil {
			risultati, senzaErrori := a.finora()
			prima := compito
			compito = func(ctx context.Context) esito {
				a.x.faseUna.Do(func() { a.x.primaFase(ctx, risultati, senzaErrori) })
				return prima(ctx)
			}
		}
		out = append(out, compito)
	}
	return out
}

// finora sono gli esiti dell'ambito registrati fin qui, in ordine, e se
// sono tutti senza errori. Va chiamata dal coordinatore.
func (a *ambito) finora() ([]NodeResult, bool) {
	var out []NodeResult
	ok := true
	for _, s := range a.slot {
		for _, v := range s {
			if v.ha {
				out = append(out, v.res)
			}
			if v.err != nil {
				ok = false
			}
		}
	}
	for _, v := range a.coda {
		if v.err != nil {
			ok = false
		}
	}
	return out, ok
}

// prontiNormali è pronti senza i nodi barriera.
func (a *ambito) prontiNormali(max int) []func(context.Context) esito {
	var out []func(context.Context) esito
	for i, n := range a.nodi {
		for _, L := range a.cicli[i] {
			if len(out) >= max {
				return out
			}
			if !L.avviato && a.tuttiFiniti(L.attese) {
				L.avviato = true
				out = append(out, a.compitoCiclo(L, a.riusaCiclo(L)))
			}
		}
		if len(out) >= max {
			return out
		}
		if a.èBarriera(n) || a.avviato[n.ID] || a.finito[n.ID] || a.assorbito[n.ID] > 0 || !a.tuttiFiniti(a.preds[n.ID]) {
			continue
		}
		a.avviato[n.ID] = true
		out = append(out, a.compitoNodo(i, n, a.daRiusare(n)))
	}
	return out
}
