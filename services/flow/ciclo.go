package flow

import (
	"context"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"sync"
)

// nuovoCiclo prepara il ciclo chiesto dal nodo in posizione idx.
func (a *ambito) nuovoCiclo(idx int, node model.Node, out plugincontract.Output) *ciclo {
	// Il sottografo a valle va rieseguito per ciascun elemento — tranne i nodi
	// che aggregano, che chiudono il ciclo e girano una volta sola alla fine.
	// Si sottraggono al giro normale solo i nodi che il ciclo esegue da sé:
	// quelli dentro (una volta per elemento) e i collettori (una volta alla
	// fine). Ciò che viene DOPO il collettore resta all'ambito: un nodo a
	// valle del collettore può avere anche un ingresso che arriva da fuori dal
	// ciclo — il caso tipico è un confronto fra i risultati raccolti e una
	// tabella di attesi — e lo aspetta come ogni altro nodo.
	L := &ciclo{iter: node, idx: idx, membri: map[uint]bool{}}
	L.valle = discendenti(a.x.c, node.ID, a.nodi[idx+1:])
	L.dentro, L.collettori = partiziona(a.x.c, node.ID, L.valle)
	for _, n := range L.dentro {
		L.membri[n.ID] = true
	}
	for _, n := range L.collettori {
		L.membri[n.ID] = true
	}

	// Un nodo del ciclo può ricevere dati anche da un ramo che non passa
	// dall'iteratore: il ciclo aspetta che quel ramo abbia finito. Non si
	// aspetta ciò che sta a valle dell'iteratore (oltre un collettore): dipende
	// dal ciclo stesso, e nei giri risulta comunque non eseguito.
	aValle := map[uint]bool{}
	for _, n := range L.valle {
		aValle[n.ID] = true
	}
	vista := map[uint]bool{}
	for _, m := range L.valle {
		if !L.membri[m.ID] {
			continue
		}
		for _, p := range a.preds[m.ID] {
			if p == node.ID || L.membri[p] || aValle[p] || vista[p] {
				continue
			}
			vista[p] = true
			L.attese = append(L.attese, p)
		}
	}

	L.porta = out.ItemsPort
	if L.porta == "" {
		L.porta = "out"
	}
	L.elementi = out.Items
	if len(L.elementi) > maxIterazioni {
		L.troncato = true
		L.elementi = L.elementi[:maxIterazioni]
	}
	return L
}

// compitoCiclo esegue un ciclo: i giri (in parallelo, al massimo par alla
// volta), poi i collettori una volta sola con quanto raccolto nell'ordine
// degli elementi.
func (a *ambito) compitoCiclo(L *ciclo, riusa bool) func(context.Context) esito {
	return func(ctx context.Context) esito {
		if riusa {
			return a.rigioca(L)
		}
		es := esito{idx: L.idx, chiude: L}

		// Ogni giro parte dallo stato corrente ma con una copia propria: i nodi
		// eseguiti in un'iterazione non devono risultare eseguiti in quella dopo.
		a.mu.Lock()
		base, baseA := copiaOutput(a.outputs), copiaBool(a.activated)
		a.mu.Unlock()

		n := len(L.elementi)
		giri := make([][]voce, n)
		// Ciò che ogni giro consegnerebbe a un nodo che aggrega viene messo da
		// parte: giro -> collettore -> porta di ingresso -> valori.
		contributi := make([]map[uint]map[string][]any, n)
		gira := func(idx int) {
			o, act := copiaOutput(base), copiaBool(baseA)
			o[L.iter.ID] = plugincontract.Output{Data: map[string]any{L.porta: L.elementi[idx]}}
			sub := a.x.nuovoAmbito(L.dentro, etichetta(a.iterazione, idx), nil, o, act, false, a.fr)
			giri[idx] = sub.esegui(ctx)
			contributi[idx] = raccogli(a.x.c, L.collettori, sub.outputs, sub.activated)
		}

		interrotto, frenato := false, false
		if a.x.seq {
			for idx := range n {
				if interrotto = ctx.Err() != nil; interrotto {
					break
				}
				if frenato = a.fr.attivo(); frenato {
					break
				}
				gira(idx)
			}
		} else {
			sem := make(chan struct{}, a.x.par)
			var wg sync.WaitGroup
			for idx := range n {
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
				}
				if interrotto = ctx.Err() != nil; interrotto {
					break
				}
				if frenato = a.fr.attivo(); frenato {
					break
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer func() { <-sem }()
					gira(idx)
				}()
			}
			wg.Wait()
		}

		for _, g := range giri {
			es.voci = append(es.voci, g...)
		}
		if interrotto {
			es.voci = append(es.voci, voce{err: ctx.Err()})
			return es
		}
		// Frenato da un errore fuori dal ciclo: il run si sta fermando, i
		// collettori non girano (l'errore è già registrato altrove).
		if frenato {
			return es
		}
		// Un giro in attesa (l'approvazione della policy su un suo nodo): i
		// collettori non girano, perché raccoglierebbero un ciclo a metà e
		// i nodi a valle lavorerebbero su dati parziali. Il ciclo è
		// incompleto e il run è WAITING: alla prosecuzione il ciclo riparte
		// da capo, con gli elementi dell'iteratore riusato.
		if conAttesa(es.voci) {
			es.attesa = true
			return es
		}

		if len(L.collettori) > 0 {
			// Il ciclo è finito: i collettori girano ora, una volta sola, con la
			// lista di quanto raccolto. Un collettore che non ha ricevuto nulla
			// parte comunque, con liste vuote: "zero risultati" è un esito, non
			// un silenzio.
			raccolto := map[uint]map[string][]any{}
			for _, cg := range contributi {
				for col, porte := range cg {
					if raccolto[col] == nil {
						raccolto[col] = map[string][]any{}
					}
					for p, vs := range porte {
						raccolto[col][p] = append(raccolto[col][p], vs...)
					}
				}
			}
			forzati := map[uint]map[string]any{}
			for _, col := range L.collettori {
				valori := map[string]any{}
				for p, lista := range raccolto[col.ID] {
					valori[p] = lista
				}
				for _, ed := range a.x.c.incoming[col.ID] {
					if _, ok := valori[ed.ToPort]; !ok {
						valori[ed.ToPort] = []any{}
					}
				}
				forzati[col.ID] = valori
			}

			// Girano solo i collettori: il resto del grafo prosegue
			// dall'ambito, che li trova eseguiti nello stato.
			a.mu.Lock()
			o, act := copiaOutput(a.outputs), copiaBool(a.activated)
			a.mu.Unlock()
			sub := a.x.nuovoAmbito(filtra(L.valle, L.collettori), a.iterazione, forzati, o, act, false, a.fr)
			es.voci = append(es.voci, sub.esegui(ctx)...)
			a.mu.Lock()
			for _, col := range L.collettori {
				if sub.activated[col.ID] {
					a.outputs[col.ID] = sub.outputs[col.ID]
					a.activated[col.ID] = true
				}
			}
			a.mu.Unlock()
		}

		es.completo = !L.troncato && senzaErrori(es.voci)
		return es
	}
}
