package flow

import (
	"context"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/relazioni"
)

// Run esegue un workflow senza valori per i parametri (valgono i default) e
// persiste il risultato (WorkflowRun + NodeRun).
func (s *Service) Run(ctx context.Context, id uint) (*dto.RunResponse, error) {
	return s.RunConParametri(ctx, id, nil)
}

// RunConParametri esegue un workflow con i valori dati per i suoi
// parametri. Valori sbagliati (un nome che il workflow non ha, un
// obbligatorio mancante) sono un *ParametriError, e il run non parte.
func (s *Service) RunConParametri(ctx context.Context, id uint, dati map[string]any) (*dto.RunResponse, error) {
	return s.runDa(ctx, id, dati, nil)
}

// runDa è RunConParametri con il trigger che lancia il run, se c'è.
func (s *Service) runDa(ctx context.Context, id uint, dati map[string]any, trigger *uint) (*dto.RunResponse, error) {
	wf, err := s.load(id)
	if err != nil {
		return nil, err
	}
	defs, err := parametriDi(wf)
	if err != nil {
		return nil, err
	}
	valori, err := RisolviParametri(defs, dati)
	if err != nil {
		return nil, err
	}
	return s.eseguiRun(ctx, wf, avvio{valori: valori, trigger: trigger})
}

// esegui lancia la ripresa del run riprende, con gli esiti precedenti da
// riusare, i valori dei parametri di quel run e il suo lancio salvato
// (WorkflowRun.Lancio), e la persiste.
func (s *Service) esegui(ctx context.Context, wf *model.Workflow, riprende *uint, precedenti []NodeResult, valori map[string]any, lancio string) (*dto.RunResponse, error) {
	return s.eseguiRun(ctx, wf, avvio{riprende: riprende, precedenti: precedenti, valori: valori, lancioRipreso: lancio})
}

// avvio dice che run eseguire: nuovo, ripresa di un altro (riprende) o
// prosecuzione di un run in attesa (esistente, vedi Prosegui).
type avvio struct {
	riprende   *uint
	precedenti []NodeResult
	// esistente è il run WAITING che prosegue, già portato a RUNNING:
	// precedenti sono i suoi stessi esiti.
	esistente *model.WorkflowRun
	// valori sono i parametri del run, già risolti (RisolviParametri); per
	// un run esistente si rileggono dal run.
	valori map[string]any
	// trigger è il trigger che lancia il run, se lo lancia il cron.
	trigger *uint
	// lancioRipreso è il lancio salvato del run ripreso (WorkflowRun.Lancio):
	// vale per la ripresa se il contesto non dice chi la lancia.
	lancioRipreso string
}

// uscitePerFinding sono gli esiti dei nodi come li vuole lo store dei
// finding. Un'uscita riusata da una ripresa conta come vista ma non come
// eseguita: i suoi finding restano aperti, non vengono mai risolti.
func uscitePerFinding(risultati []NodeResult) []findings.NodeOutput {
	out := make([]findings.NodeOutput, 0, len(risultati))
	for _, nr := range risultati {
		out = append(out, findings.NodeOutput{
			NodeID: nr.NodeID, Ran: nr.Status == model.RunSuccess && !nr.Riusato, Output: nr.Output,
		})
	}
	return out
}

// uscitePerRelazioni sono gli esiti dei nodi come li vuole lo store delle
// relazioni: un nodo riusato da una ripresa non ha guardato di nuovo, e le
// sue relazioni restano quelle salvate.
func uscitePerRelazioni(risultati []NodeResult) []relazioni.Uscita {
	out := make([]relazioni.Uscita, 0, len(risultati))
	for _, nr := range risultati {
		out = append(out, relazioni.Uscita{
			NodeID: nr.NodeID, Ran: nr.Status == model.RunSuccess && !nr.Riusato, Data: nr.Output.Data,
		})
	}
	return out
}
