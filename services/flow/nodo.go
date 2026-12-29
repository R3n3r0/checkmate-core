package flow

import (
	"context"
	"fmt"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/metrics"
	"go-va-continous-scanner/services/runctx"
	"time"
)

// ingressi calcola i dati in ingresso al nodo, se il nodo si attiva e quali
// porte hanno ricevuto il valore dall'uscita approved di approval-gate (per
// le porte con RequiresApproval, vedi pluginhost.VerificaApprovazione). Va
// chiamata con a.mu acquisito.
func (a *ambito) ingressi(node model.Node) (map[string]any, bool, map[string]bool) {
	// Esecuzione condizionale: un nodo si attiva se è una sorgente (nessun
	// edge in ingresso) oppure se almeno un edge a monte ha "sparato" un
	// valore. Un edge spara quando il nodo sorgente è stato eseguito e ha
	// prodotto un valore non nullo sulla porta di uscita. Così un nodo di
	// alert collegato alla porta "drift" parte solo quando il drift esiste.
	inc := a.x.c.incoming[node.ID]
	inData := map[string]any{}
	approvati := map[string]bool{}
	activate := len(inc) == 0

	// Un nodo che aggrega riceve i valori raccolti lungo il ciclo, non
	// quelli di un singolo giro: gli edge in ingresso sono già stati letti.
	if forced, ok := a.forzati[node.ID]; ok {
		for k, v := range forced {
			inData[k] = v
		}
		activate = true
		inc = nil
	}

	for _, ed := range inc {
		if !a.activated[ed.FromNodeID] {
			continue
		}
		up := a.outputs[ed.FromNodeID]
		if up.Data == nil {
			continue
		}
		if v, ok := up.Data[ed.FromPort]; ok && v != nil {
			inData[ed.ToPort] = v
			// Vince l'ultimo edge che scrive la porta: anche l'approvazione
			// è la sua.
			approvati[ed.ToPort] = a.x.c.plugin[ed.FromNodeID] == pluginhost.NodoApprovazione && ed.FromPort == pluginhost.PortaApprovato
			activate = true
		}
	}
	return inData, activate, approvati
}

// compitoNodo esegue (o riusa) un nodo.
func (a *ambito) compitoNodo(idx int, node model.Node, prec *NodeResult) func(context.Context) esito {
	return func(ctx context.Context) esito {
		es := esito{idx: idx, nodo: node.ID}
		var out plugincontract.Output
		if prec != nil {
			out = prec.Output
			es.riusato = true
		} else {
			a.mu.Lock()
			inData, activate, approvati := a.ingressi(node)
			a.mu.Unlock()
			if !activate {
				r := NodeResult{NodeID: node.ID, Status: model.RunSkipped, Iterazione: a.iterazione}
				a.x.avvisa(r)
				es.voci = []voce{{res: r, ha: true}}
				es.saltato = true
				return es
			}
			in := plugincontract.Input{Data: inData, Config: configDelNodo(node)}
			var execErr error
			inizio := time.Now()
			if !a.radice && a.x.barriera != nil && a.x.barriera(node) {
				// Un nodo barriera aspetta la fine del resto del run, e un giro
				// di ciclo non è la fine di niente.
				execErr = fmt.Errorf("il nodo non può stare dentro un ciclo: gira quando il resto del run è finito, mettilo dopo collect")
			} else {
				// Il nodo sa chi è: un nodo built-in che apre qualcosa di
				// persistente (approval-gate) lo lega al nodo e al giro.
				nodeCtx := runctx.ConNodo(ctx, runctx.Nodo{ID: node.ID, Iterazione: a.iterazione})
				nodeCtx = pluginhost.ConIngressiApprovati(nodeCtx, approvati)
				if execErr = a.x.preparaIngresso(nodeCtx, node, a.iterazione, &in); execErr == nil {
					out, execErr = a.x.chiama(nodeCtx, node, in)
					if execErr == nil && a.x.dopo != nil {
						execErr = a.x.dopo(nodeCtx, node, a.iterazione, &out)
					}
				}
			}
			es.durata = time.Since(inizio)
			var attesaErr error
			if execErr != nil && èAttesa(execErr) {
				if a.radice || èAttesaNeiCicli(execErr) {
					attesaErr, execErr = execErr, nil
				} else {
					// Dentro un ciclo l'attesa fermerebbe un giro solo, e una
					// ripresa non riprende un ciclo a metà. Solo un'attesa
					// legata al giro (l'approvazione della policy) lo può:
					// il ciclo resta incompleto e riparte alla prosecuzione.
					execErr = fmt.Errorf("il nodo non può stare dentro un ciclo: mette in attesa il run intero, mettilo prima dell'iteratore o dopo collect")
				}
			}
			esitoMetrica := model.RunSuccess
			switch {
			case execErr != nil:
				esitoMetrica = model.RunFailed
			case attesaErr != nil:
				esitoMetrica = model.RunWaiting
			}
			metrics.EsecuzioniNodo.Inc(node.PluginID, string(esitoMetrica))
			if execErr != nil {
				r := NodeResult{NodeID: node.ID, Status: model.RunFailed, Err: execErr, Iterazione: a.iterazione, Durata: es.durata}
				a.x.avvisa(r)
				es.voci = []voce{{res: r, ha: true, err: fmt.Errorf("nodo %q (%s): %w", node.Name, node.PluginID, execErr)}}
				// Dentro un ciclo l'errore riguarda un elemento: si ferma questo
				// giro, non l'intera esecuzione. Fuori dal ciclo si ferma tutto.
				es.fallito = true
				return es
			}
			if attesaErr != nil {
				// Le porte già emesse (la richiesta da notificare) sparano:
				// i nodi a valle girano. Le altre restano vuote, e i loro
				// nodi saltati. Niente Items: un nodo in attesa non itera.
				out.Items = nil
				a.mu.Lock()
				a.activated[node.ID] = true
				a.outputs[node.ID] = out
				a.mu.Unlock()
				r := NodeResult{NodeID: node.ID, Status: model.RunWaiting, Output: out, Err: attesaErr, Iterazione: a.iterazione, Durata: es.durata}
				a.x.avvisa(r)
				es.voci = []voce{{res: r, ha: true, attesa: true}}
				es.attesa = true
				return es
			}
		}

		a.mu.Lock()
		a.activated[node.ID] = true
		a.outputs[node.ID] = out
		a.mu.Unlock()
		r := NodeResult{NodeID: node.ID, Status: model.RunSuccess, Output: out, Iterazione: a.iterazione, Riusato: es.riusato, Durata: es.durata}
		a.x.avvisa(r)
		es.voci = []voce{{res: r, ha: true}}

		// Il nodo chiede di dare in pasto al flow un elemento alla volta.
		if out.Items != nil {
			L := a.nuovoCiclo(idx, node, out)
			es.ciclo = L
			if L.troncato {
				es.voci = append(es.voci, voce{err: fmt.Errorf("il nodo %q produce %d elementi, oltre il limite di %d",
					node.Name, len(out.Items), maxIterazioni)})
			}
		}
		return es
	}
}
