package agent

import (
	"context"
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/conoscenza"
	"go-va-continous-scanner/services/runctx"

	"github.com/cloudwego/eino/schema"
)

// esegui è l'esecuzione del planner: una sola Generate, poi decomposizione in
// dati.
func (p *Pianificatore) esegui(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	// A ingaggio assente il planner non si attiva: decompone l'ingaggio del
	// run e senza non ha nulla da fare (comportamento storico).
	run, ok := runctx.RunDi(ctx)
	if !ok || run.IngaggioID == 0 {
		return plugincontract.Output{}, errPlannerSenzaIngaggio
	}
	cv, err := parsePlannerConfig(in.Config, p.inner.ManifestOf)
	if err != nil {
		return plugincontract.Output{}, err
	}
	// Il perimetro autorevole è quello approvato dell'ingaggio, portato dalla
	// policy in Input.NetScope (come per il worker, §1.7): FAIL-CLOSED, un
	// planner legato a un ingaggio senza perimetro disponibile non parte.
	tetto, err := tettoDaScope(in.NetScope)
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("planner: il run è legato all'ingaggio %d ma il suo perimetro non è disponibile (%w): il planner non parte", run.IngaggioID, err)
	}
	perimetro := &Perimetro{}
	for i, m := range tetto {
		perimetro.modelli = append(perimetro.modelli, tetto[i])
		perimetro.voci = append(perimetro.voci, m.String())
	}

	base, endpoint, nomeModello, err := p.NuovoModello(ctx, cv.Model)
	if err != nil {
		return plugincontract.Output{}, err
	}

	st := &statoPlanner{}
	nonce := nuovoNonce()
	// Memoria dalla conoscenza (fail-open): partizionata per team+ingaggioID
	// del run. È un dato NON FIDATO: entra nel prompt solo fra delimitatori.
	ricordi := p.memoriaDi(ctx, run, cv.Objective, st)
	// Nome/descrizione dell'ingaggio (fail-open): anche questo dato non fidato.
	dett := p.dettagliIngaggio(run, st)

	system, user := promptPlanner(cv, perimetro, run, nonce, dett, ricordi)
	mb := &modelloPlannerABudget{inner: base, st: st}
	msg, genErr := mb.Generate(ctx, []*schema.Message{schema.SystemMessage(system), schema.UserMessage(user)})
	if genErr != nil || msg == nil {
		motivo := "nessuna risposta"
		if genErr != nil {
			motivo = tronca(genErr.Error(), maxErrore)
		}
		return plugincontract.Output{}, fmt.Errorf("planner: la chiamata al modello è fallita: %s", motivo)
	}

	piano := p.decomponi(ctx, cv, perimetro, run, msg.Content, st)
	piano.IngaggioID = run.IngaggioID
	piano.IngaggioVersione = run.IngaggioVersione
	piano.Objective = cv.Objective
	piano.Perimetro = perimetro.Voci()
	piano.Endpoint = endpoint
	piano.Model = nomeModello
	piano.GenerateCalls = st.generate
	piano.Memoria = ricordiPerPiano(ricordi)
	piano.Avvisi = st.avvisi

	report := reportPiano(piano)
	out := plugincontract.Output{Data: map[string]any{
		PortPiano:         comeJSON(piano),
		PortReportPlanner: report,
	}}
	// Separazione STRUTTURALE degli stream in uscita (§5.2/§5.3): i task recon
	// iterano verso il worker ReAct su PortTask (iterazione nativa dell'engine);
	// i task offensivi (DaGated) NON iterano col recon — l'engine assorbe nel
	// ciclo tutti i discendenti dell'iteratore e un ramo fratello verrebbe
	// saltato — e NON devono finire al worker: escono come LISTA sulla porta
	// dedicata PortTaskOffensivo, da collegare a nodi gated / approval-gate.
	// L'esecuzione (e la ri-validazione al lancio) è dell'engine, parte 2; qui
	// si dichiara soltanto cosa va iterato e cosa va gated.
	var recon, offensivi []any
	for _, c := range piano.Compiti {
		if c.DaGated {
			offensivi = append(offensivi, comeJSON(c))
		} else {
			recon = append(recon, comeJSON(c))
		}
	}
	if len(recon) > 0 {
		out.ItemsPort = PortTask
		out.Items = recon
	}
	if len(offensivi) > 0 {
		out.Data[PortTaskOffensivo] = offensivi
	}
	render, _ := json.Marshal(map[string]any{"text": report})
	out.Render = render

	logger.LogInfo(fmt.Sprintf("planner: ingaggio %d, %d task (%d recon, %d offensivi da gated), %d chiamata/e al modello, modello %s",
		run.IngaggioID, len(piano.Compiti), piano.Recon, piano.Offensivi, st.generate, nomeModello))
	for _, w := range piano.Avvisi {
		logger.LogInfo("planner: " + w)
	}
	return out, nil
}

// memoriaDi interroga la conoscenza come memoria del bersaglio (§9.4),
// partizionata per team+ingaggioID del run. FAIL-OPEN: a indice spento o in
// errore torna nil e il piano si fa comunque.
func (p *Pianificatore) memoriaDi(ctx context.Context, run runctx.Run, query string, st *statoPlanner) []conoscenza.Risultato {
	if p.Ricordi == nil || !p.Ricordi.Attivo() {
		return nil
	}
	res, err := p.Ricordi.Cerca(ctx, query, conoscenza.Filtri{Team: run.Team, IngaggioID: run.IngaggioID}, kMemoria)
	if err != nil {
		st.avvisi = append(st.avvisi, "memoria della conoscenza non disponibile: il piano prosegue senza (fail-open)")
		logger.LogErrorWithLine(err, "planner: ricerca nella conoscenza fallita (fail-open)")
		return nil
	}
	return res
}

// dettagliIngaggio legge nome/descrizione dell'ingaggio del run dalla fonte, se
// collegata. FAIL-OPEN: un errore o l'assenza della fonte non ferma il piano.
func (p *Pianificatore) dettagliIngaggio(run runctx.Run, st *statoPlanner) DettagliIngaggio {
	if p.Ingaggi == nil {
		return DettagliIngaggio{}
	}
	d, err := p.Ingaggi.DescrizioneIngaggio(run.IngaggioID)
	if err != nil {
		st.avvisi = append(st.avvisi, "descrizione dell'ingaggio non disponibile: il piano prosegue senza (fail-open)")
		logger.LogErrorWithLine(err, "planner: lettura della descrizione dell'ingaggio fallita (fail-open)")
		return DettagliIngaggio{}
	}
	return d
}

// ricordiPerPiano riduce i ricordi a identità+punteggio per la console (il
// testo grezzo resta un dato non fidato, dato solo al modello).
func ricordiPerPiano(res []conoscenza.Risultato) []RicordoPiano {
	if len(res) == 0 {
		return nil
	}
	out := make([]RicordoPiano, 0, len(res))
	for _, r := range res {
		out = append(out, RicordoPiano{ID: r.ID, Kind: r.Kind, Punteggio: r.Punteggio})
	}
	return out
}
