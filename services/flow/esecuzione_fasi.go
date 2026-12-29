package flow

import (
	"context"
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/conoscenza"
	"go-va-continous-scanner/services/metrics"
	"go-va-continous-scanner/services/runctx"
)

// preparaEsecuzione risolve i valori del run, applica i parametri al grafo e
// costruisce (creandolo a DB se nuovo) il WorkflowRun da eseguire. Torna il
// grafo parametrizzato, il run e l'origine metrica eventualmente aggiornata.
func (s *Service) preparaEsecuzione(ctx context.Context, wf *model.Workflow, av avvio, valori map[string]any, origine string) (model.Workflow, model.WorkflowRun, string, error) {
	if av.esistente != nil {
		v, err := valoriDelRun(av.esistente)
		if err != nil {
			return model.Workflow{}, model.WorkflowRun{}, origine, err
		}
		valori = v
	}
	// I valori si applicano prima di creare il run: una config che non li
	// accetta non lascia un run fallito a metà.
	grafo, err := conParametri(wf, valori)
	if err != nil {
		return model.Workflow{}, model.WorkflowRun{}, origine, err
	}
	var run model.WorkflowRun
	switch {
	case av.esistente != nil:
		origine = metrics.OrigineApprovazione
		run = *av.esistente
		run.NodeRuns = nil
	default:
		if av.riprende != nil {
			origine = metrics.OrigineRipresa
		}
		defs, err := parametriDi(wf)
		if err != nil {
			return model.Workflow{}, model.WorkflowRun{}, origine, err
		}
		params := ""
		if len(valori) > 0 {
			b, err := json.Marshal(valori)
			if err != nil {
				return model.Workflow{}, model.WorkflowRun{}, origine, err
			}
			params = string(b)
		}
		run = model.WorkflowRun{
			WorkflowID: wf.ID, Status: model.RunRunning,
			GraphHash: ImprontaGrafo(*wf), ResumedFrom: av.riprende,
			Params: params, Scope: Ambito(defs, valori), TriggerID: av.trigger,
		}
		// Chi lancia il run si salva con il run: una prosecuzione dopo
		// un'approvazione non ha più il contesto del lancio.
		run.Lancio = codificaLancio(lancioDelRun(ctx, run, origine, av.lancioRipreso))
		if err := s.db.Create(&run).Error; err != nil {
			return model.Workflow{}, model.WorkflowRun{}, origine, err
		}
	}
	return grafo, run, origine, nil
}

// dopoEsecuzione esegue le fasi successive al salvataggio del run: finding,
// conoscenza, asset scoperti, riepilogo, chiusura delle approvazioni rimaste
// aperte e ripartenza di un run in attesa. Ogni errore resta nel log e non
// invalida il run, già persistito.
func (s *Service) dopoEsecuzione(ctx context.Context, wf *model.Workflow, run model.WorkflowRun, result Result, rc runctx.Run, ambito func() string, decisioni *decisioniDelRun) {
	// Finding: il run è già salvato, quindi un errore qui non lo invalida;
	// resta nel log e i finding si riallineano al prossimo run riuscito.
	// Se finding-events ha già fatto registrare una parte del run, qui gli
	// stessi finding si ritrovano aggiornati e non generano altri eventi.
	current := make([]uint, 0, len(wf.Nodes))
	for _, n := range wf.Nodes {
		current = append(current, n.ID)
	}
	if _, err := s.findings.RecordRunNodesInAmbito(run.ID, wf.ID, ambito(), run.Status, uscitePerFinding(result.Results), current); err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("run %d: salvataggio dei finding fallito", run.ID))
	}
	// Conoscenza: come i finding, un errore resta nel log e il nodo riscrive
	// la sua al prossimo run riuscito. L'ingest unificato materializza le
	// relazioni sul grafo (come prima) e, a vettoriale acceso, indicizza
	// relazioni e finding con la partizione del run (team + ingaggio): la
	// dimensione semantica è fail-open e non invalida il grafo.
	if err := s.conoscenza.IngerisciRun(ctx, conoscenza.RunRif{
		RunID: run.ID, WorkflowID: wf.ID, Ambito: ambito(), Team: rc.Team, IngaggioID: rc.IngaggioID,
	}, uscitePerRelazioni(result.Results), uscitePerFinding(result.Results)); err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("run %d: ingest della conoscenza fallito", run.ID))
	}
	// Asset: gli host visti entrano nell'inventario, da confermare.
	scoperti := s.registraScoperti(wf, run.ID, result.Results)
	// Riepilogo: dopo i finding, perché conta gli eventi che il run ha
	// registrato. Un run in attesa lo riceve quando si conclude.
	if run.Status != model.RunWaiting {
		s.salvaRiepilogo(run.ID, scoperti, false)
	}

	// Le richieste della policy ancora aperte di un run che non si è fermato
	// in attesa (un altro nodo è fallito) non fanno più proseguire niente:
	// si chiudono, e una ripresa chiede di nuovo.
	if run.Status != model.RunWaiting && s.approvazioni != nil && decisioni.approvazioniChieste() {
		if err := s.approvazioni.AnnullaPolicyDelRun(run.ID, fmt.Sprintf("il run %d si è concluso (%s) senza fermarsi in attesa: una ripresa chiede di nuovo", run.ID, run.Status)); err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("run %d: annullamento delle approvazioni della policy", run.ID))
		}
	}

	// Un run fermo in attesa: la decisione può essere arrivata mentre il
	// resto del run finiva, e allora prosegue subito.
	if run.Status == model.RunWaiting && s.dopoAttesa != nil {
		s.dopoAttesa(run.ID)
	}
}
