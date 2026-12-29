package flow

import (
	"errors"
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findings"
	"slices"

	"gorm.io/gorm"
)

// RiepilogoRun ritorna il riepilogo di un run e, se l'output dei nodi c'è
// ancora, i suoi finding (al più MaxFindingRisposta). Un run concluso prima
// dei riepiloghi lo riceve ora, calcolato dall'output.
func (s *Service) RiepilogoRun(runID uint) (*dto.RunSummaryResponse, error) {
	run, err := s.runConNodi(runID)
	if err != nil {
		return nil, err
	}
	out := &dto.RunSummaryResponse{RunID: run.ID, WorkflowID: run.WorkflowID, OutputPruned: run.OutputPruned,
		Findings: []dto.RunFinding{}}
	var trovati []dto.RunFinding
	if !run.OutputPruned {
		if trovati, err = s.trovatiDelRun(run); err != nil {
			return nil, err
		}
	}
	if d := riepilogoSalvato(run); d != nil {
		out.Summary = *d
	} else {
		out.Summary = s.calcolaRiepilogo(run, run.NodeRuns, trovati, 0)
	}
	if !run.OutputPruned {
		out.Findings = slices.Clone(trovati)
		if len(out.Findings) > MaxFindingRisposta {
			out.Findings, out.Truncated = out.Findings[:MaxFindingRisposta], true
		}
	}
	return out, nil
}

// ImpronteRun dà il workflow del run e le impronte dei finding che ha
// trovato, per il filtro run_id dei finding. ErrOutputPotato se l'output
// non c'è più. Lo stato del run (esiste, concluso, potato) si rilegge
// sempre, con una query leggera; i finding vengono da trovatiDelRun.
func (s *Service) ImpronteRun(runID uint) (uint, []string, error) {
	var run model.WorkflowRun
	if err := s.db.Select("id", "workflow_id", "status", "output_pruned").First(&run, runID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return 0, nil, fmt.Errorf("%w: run_id: il run %d non esiste", findings.ErrInvalidFilter, runID)
		}
		return 0, nil, err
	}
	if run.OutputPruned {
		return 0, nil, fmt.Errorf("%w: run_id: %v", findings.ErrInvalidFilter, ErrOutputPotato)
	}
	trovati, err := s.trovatiDelRun(&run)
	if err != nil {
		return 0, nil, err
	}
	fps := make([]string, len(trovati))
	for i, f := range trovati {
		fps[i] = f.Fingerprint
	}
	return run.WorkflowID, fps, nil
}

// runConNodi legge un run con i suoi NodeRun senza l'output: per esiti,
// durate e riepilogo basta, e l'output di un run con migliaia di nodi è la
// parte che pesa. I finding vengono da trovatiDelRun.
func (s *Service) runConNodi(runID uint) (*model.WorkflowRun, error) {
	var run model.WorkflowRun
	if err := s.db.Preload("NodeRuns", func(db *gorm.DB) *gorm.DB { return db.Omit("output").Order("id") }).
		First(&run, runID).Error; err != nil {
		return nil, err
	}
	return &run, nil
}

// trovatiDelRun sono i finding che i nodi del run hanno trovato, letti
// dall'output (vuoti per un run potato). Quelli di un run concluso non
// cambiano: si tengono in memoria per gli ultimi maxTrovatiInMemoria run,
// perché la pagina di un run, il confronto e i finding filtrati per run li
// chiedono più volte, e ogni volta si rileggerebbe tutto l'output.
// Il chiamante non modifica la slice ritornata.
func (s *Service) trovatiDelRun(run *model.WorkflowRun) ([]dto.RunFinding, error) {
	if run.OutputPruned {
		return nil, nil
	}
	concluso := run.Status == model.RunSuccess || run.Status == model.RunFailed
	if concluso {
		if t, ok := s.trovati.leggi(run.ID); ok {
			return t, nil
		}
	}
	var nodi []model.NodeRun
	if err := s.db.Select("id", "node_id", "output").Where("run_id = ?", run.ID).Order("id").Find(&nodi).Error; err != nil {
		return nil, err
	}
	t := trovatiNelRun(nodi)
	if concluso {
		s.trovati.metti(run.ID, t)
	}
	return t, nil
}
