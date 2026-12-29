package flow

import (
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
)

// rifRun è il run in testa al confronto. Un run senza riepilogo salvato (di
// prima dei riepiloghi, non ancora completato) lo riceve calcolato al volo
// dai nodi e dai finding già letti.
func (s *Service) rifRun(run *model.WorkflowRun, trovati []dto.RunFinding) dto.RunRef {
	d := riepilogoSalvato(run)
	if d == nil {
		calcolato := s.calcolaRiepilogo(run, run.NodeRuns, trovati, 0)
		d = &calcolato
	}
	return dto.RunRef{ID: run.ID, WorkflowID: run.WorkflowID, Status: run.Status, StartedAt: run.CreatedAt,
		Params: valoriLeggibili(run), Summary: d}
}

// ConfrontaRun confronta il run target con il run base: finding comparsi,
// spariti e cambiati, e i nodi affiancati. I due run devono essere conclusi
// e avere ancora l'output dei nodi; possono essere di workflow diversi (i
// finding si riconoscono dall'impronta), ma i nodi si affiancano solo per ID.
func (s *Service) ConfrontaRun(baseID, targetID uint) (*dto.RunComparison, error) {
	if baseID == targetID {
		return nil, &ConfrontoError{"servono due run diversi"}
	}
	var runs [2]*model.WorkflowRun
	var trovati [2][]dto.RunFinding
	for i, id := range []uint{baseID, targetID} {
		run, err := s.runConNodi(id)
		if err != nil {
			return nil, err
		}
		if run.Status == model.RunRunning || run.Status == model.RunWaiting {
			return nil, &ConfrontoError{fmt.Sprintf("il run %d non è concluso", id)}
		}
		if run.OutputPruned {
			return nil, &ConfrontoError{fmt.Sprintf("run %d: %s", id, ErrOutputPotato.Error())}
		}
		if trovati[i], err = s.trovatiDelRun(run); err != nil {
			return nil, err
		}
		runs[i] = run
	}
	base, target := runs[0], runs[1]
	prima, dopo := trovati[0], trovati[1]
	out := &dto.RunComparison{Base: s.rifRun(base, prima), Target: s.rifRun(target, dopo),
		Added: []dto.RunFinding{}, Removed: []dto.RunFinding{}, Changed: []dto.FindingChange{}, Nodes: []dto.NodeComparison{}}

	perImpronta := make(map[string]dto.RunFinding, len(prima))
	for _, f := range prima {
		perImpronta[f.Fingerprint] = f
	}
	visti := make(map[string]bool, len(dopo))
	for _, f := range dopo {
		visti[f.Fingerprint] = true
		p, ok := perImpronta[f.Fingerprint]
		switch {
		case !ok:
			out.Added = append(out.Added, f)
		case p.Severity != f.Severity || p.Title != f.Title:
			out.Changed = append(out.Changed, dto.FindingChange{Before: p, After: f})
		default:
			out.Unchanged++
		}
	}
	for _, f := range prima {
		if !visti[f.Fingerprint] {
			out.Removed = append(out.Removed, f)
		}
	}
	taglia := func(n int) int {
		if n > MaxFindingRisposta {
			out.Truncated = true
			return MaxFindingRisposta
		}
		return n
	}
	out.Added = out.Added[:taglia(len(out.Added))]
	out.Removed = out.Removed[:taglia(len(out.Removed))]
	out.Changed = out.Changed[:taglia(len(out.Changed))]

	out.Nodes = s.nodiAffiancati(base, target, prima, dopo)
	return out, nil
}

// nodiAffiancati mette i nodi dei due run uno accanto all'altro, nell'ordine
// dei nodi del workflow del run target, poi quelli che il workflow non ha
// più. Un nodo dentro un ciclo ha più esecuzioni: conta l'ultima.
func (s *Service) nodiAffiancati(base, target *model.WorkflowRun, prima, dopo []dto.RunFinding) []dto.NodeComparison {
	nomi := map[uint][2]string{}
	var ordine []uint
	for _, wfID := range []uint{target.WorkflowID, base.WorkflowID} {
		var nodi []model.Node
		if err := s.db.Unscoped().Where("workflow_id = ?", wfID).Order("id").Find(&nodi).Error; err != nil {
			logger.LogErrorWithLine(err, "nodi per il confronto dei run")
		}
		for _, n := range nodi {
			if _, ok := nomi[n.ID]; !ok {
				nomi[n.ID] = [2]string{n.Name, n.PluginID}
			}
		}
	}
	righe := map[uint]*dto.NodeComparison{}
	riga := func(id uint) *dto.NodeComparison {
		if r, ok := righe[id]; ok {
			return r
		}
		r := &dto.NodeComparison{NodeID: id, Name: nomi[id][0], PluginID: nomi[id][1]}
		if r.Name == "" {
			r.Name = fmt.Sprintf("nodo %d", id)
		}
		righe[id] = r
		ordine = append(ordine, id)
		return r
	}
	for _, nr := range target.NodeRuns {
		r := riga(nr.NodeID)
		r.TargetStatus, r.TargetDuration = nr.Status, nr.DurataMs
	}
	for _, nr := range base.NodeRuns {
		r := riga(nr.NodeID)
		r.BaseStatus, r.BaseDuration = nr.Status, nr.DurataMs
	}
	for _, f := range prima {
		if f.NodeID != 0 {
			riga(f.NodeID).BaseFindings++
		}
	}
	for _, f := range dopo {
		if f.NodeID != 0 {
			riga(f.NodeID).TargetFindings++
		}
	}
	out := make([]dto.NodeComparison, 0, len(ordine))
	for _, id := range ordine {
		out = append(out, *righe[id])
	}
	return out
}
