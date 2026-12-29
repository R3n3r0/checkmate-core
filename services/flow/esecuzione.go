package flow

import (
	"context"
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findingevents"
	"go-va-continous-scanner/services/metrics"
	"go-va-continous-scanner/services/runctx"
	"time"

	"gorm.io/gorm"
)

func (s *Service) eseguiRun(ctx context.Context, wf *model.Workflow, av avvio) (*dto.RunResponse, error) {
	inizio := time.Now()
	origine := metrics.OrigineDi(ctx)
	precedenti := av.precedenti
	valori := av.valori
	grafo, run, origine, err := s.preparaEsecuzione(ctx, wf, av, valori, origine)
	if err != nil {
		return nil, err
	}
	// L'ambito si rilegge dal run a ogni scrittura (finding, stato,
	// relazioni): se nel frattempo un riallineamento (RiallineaAmbiti) l'ha
	// cambiato, il run scrive nel nuovo invece di lasciare righe orfane
	// nel vecchio.
	ambito := func() string {
		var sc string
		if err := s.db.Model(&model.WorkflowRun{}).Where("id = ?", run.ID).Select("scope").Scan(&sc).Error; err != nil {
			return run.Scope
		}
		return sc
	}

	// Il run nel contesto dei nodi: approval-gate vi lega le sue richieste,
	// e vi registra i segreti (i link firmati) da non salvare.
	rc := runctx.Nuovo(run.ID, wf.ID, s.catena(run))
	rc.Team = wf.Team
	rc.Lancio = lancioDelRun(ctx, run, origine, av.lancioRipreso)
	// L'ingaggio del run viene dal lancio (salvato e rigiocato alle riprese):
	// 0 = run non legato, comportamento storico.
	rc.IngaggioID, rc.IngaggioVersione = rc.Lancio.IngaggioID, rc.Lancio.IngaggioVersione
	ctx = runctx.ConRun(ctx, rc)
	// Le decisioni della policy, prese nel gancio prima di ogni nodo,
	// tornano qui nel NodeRun dello stesso nodo e giro.
	decisioni := &decisioniDelRun{prosegue: av.esistente != nil}
	salva := func(nr NodeResult) model.NodeRun {
		if d, ok := decisioni.di(nr.NodeID, nr.Iterazione); ok && !nr.Riusato {
			nr.Policy = d
		}
		row := nodeRunDi(run.ID, nr)
		row.Output = rc.Segreti.Maschera(row.Output)
		row.Error = rc.Segreti.Maschera(row.Error)
		row.Policy = rc.Segreti.Maschera(row.Policy)
		return row
	}

	// Avanzamento: gli esiti dei nodi fuori dai cicli si salvano appena
	// arrivano, così un run interrotto da un riavvio lascia ciò che ha
	// completato e si può riprendere. I giri dei cicli no: un ciclo si
	// riprende solo intero, e lo si sa completo solo alla fine. Quando un
	// run in attesa prosegue, l'esito di un nodo prende il posto di quello
	// salvato prima della pausa.
	notifica := func(nr NodeResult) {
		if nr.Iterazione != "" {
			return
		}
		row := salva(nr)
		err := s.db.Transaction(func(tx *gorm.DB) error {
			if av.esistente != nil {
				if err := tx.Unscoped().Where("run_id = ? AND node_id = ? AND iterazione = ?", run.ID, nr.NodeID, "").
					Delete(&model.NodeRun{}).Error; err != nil {
					return err
				}
			}
			return tx.Create(&row).Error
		})
		if err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("run %d: salvataggio dell'avanzamento fallito", run.ID))
		}
	}
	// I nodi finding-events girano per ultimi, e subito prima si registrano
	// i finding raccolti fin lì: il nodo legge dalla fase cosa il run ha
	// cambiato nello storico. Con gli esiti in errore non si risolve nulla,
	// come per un run fallito.
	fase := findingevents.NuovaFase(run.ID, wf.ID)
	primaFase := func(_ context.Context, risultati []NodeResult, senzaErrori bool) {
		_, trans, err := s.findings.RecordRunPartialInAmbito(run.ID, wf.ID, ambito(), senzaErrori, uscitePerFinding(risultati))
		if err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("run %d: salvataggio dei finding prima di finding-events fallito", run.ID))
		}
		fase.Registra(trans, senzaErrori, err)
	}
	// Policy, stato persistente dei nodi e metadati degli asset, per i
	// plugin che li dichiarano nel manifest (stato.go).
	prima, dopo := s.ganci(wf.ID, run.ID, ambito, decisioni)
	result := s.engine.RunConOpzioni(findingevents.ConFase(ctx, fase), grafo, Opzioni{
		Precedenti: precedenti, Notifica: notifica,
		Barriera:     func(n model.Node) bool { return findingevents.Barriera(n.PluginID) },
		PrimaFase:    primaFase,
		PrimaDelNodo: prima, DopoIlNodo: dopo,
	})

	if av.esistente != nil {
		// Ciò che il run aveva fatto prima della pausa l'ha fatto lui: non
		// è un esito riusato da un altro run, e i suoi finding si risolvono.
		propriEsiti(result.Results, precedenti)
	}

	// Esito finale: l'avanzamento lascia il posto ai NodeRun nell'ordine di
	// Results (topologico, giri in ordine di elemento), che non dipende da
	// quale ramo parallelo è finito prima.
	rows := make([]model.NodeRun, 0, len(result.Results))
	for _, nr := range result.Results {
		rows = append(rows, salva(nr))
	}
	run.Status = result.Status
	metrics.RunConclusi.Inc(string(run.Status), origine)
	metrics.DurataRun.Osserva(time.Since(inizio).Seconds(), string(run.Status))
	run.Error = ""
	if result.Err != nil {
		run.Error = rc.Segreti.Maschera(result.Err.Error())
	}
	if run.Status == model.RunWaiting {
		run.Error = rc.Segreti.Maschera(motivoAttesa(result.Results))
	}
	err = s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Unscoped().Where("run_id = ?", run.ID).Delete(&model.NodeRun{}).Error; err != nil {
			return err
		}
		if len(rows) > 0 {
			if err := tx.CreateInBatches(&rows, 200).Error; err != nil {
				return err
			}
		}
		return tx.Save(&run).Error
	})
	if err != nil {
		return nil, err
	}

	// Fasi successive al salvataggio del run (finding, conoscenza, asset,
	// riepilogo, approvazioni e ripartenza dall'attesa): il run è già
	// persistito, quindi ogni errore resta nel log e non lo invalida.
	s.dopoEsecuzione(ctx, wf, run, result, rc, ambito, decisioni)

	// Ricarica il run con i NodeRun per la risposta.
	var full model.WorkflowRun
	if err := s.db.Preload("NodeRuns", nodeRunInOrdine).First(&full, run.ID).Error; err != nil {
		return nil, err
	}
	return toRunResponse(&full), nil
}
