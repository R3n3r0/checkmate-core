package flow

import (
	"encoding/json"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"time"

	"gorm.io/gorm"
)

// ListRuns restituisce lo storico delle esecuzioni di un workflow, dalla più
// recente, senza il dettaglio per nodo.
func (s *Service) ListRuns(workflowID uint) ([]dto.RunSummary, error) {
	return s.ListRunsDa(workflowID, DefaultRunsPerPagina, 0)
}

// Pagine dello storico dei run: un trigger sugli asset ne aggiunge uno per
// asset a ogni scatto, e lo storico intero non sta in una risposta.
const (
	DefaultRunsPerPagina = 200
	MaxRunsPerPagina     = 1000
)

// ListRunsDa è una pagina dello storico: al più limite run (fra 1 e
// MaxRunsPerPagina), dal più recente, con ID minore di primaDi se non è 0.
func (s *Service) ListRunsDa(workflowID uint, limite int, primaDi uint) ([]dto.RunSummary, error) {
	if limite <= 0 {
		limite = DefaultRunsPerPagina
	}
	limite = min(limite, MaxRunsPerPagina)
	q := s.db.Where("workflow_id = ?", workflowID)
	if primaDi > 0 {
		q = q.Where("id < ?", primaDi)
	}
	var runs []model.WorkflowRun
	if err := q.Order("id desc").Limit(limite).Find(&runs).Error; err != nil {
		return nil, err
	}
	summaries := make([]dto.RunSummary, 0, len(runs))
	for _, r := range runs {
		summaries = append(summaries, dto.RunSummary{
			ID:           r.ID,
			WorkflowID:   r.WorkflowID,
			Status:       r.Status,
			Error:        r.Error,
			StartedAt:    r.CreatedAt,
			FinishedAt:   fineRun(&r),
			ResumedFrom:  r.ResumedFrom,
			Params:       valoriLeggibili(&r),
			TriggerID:    r.TriggerID,
			Summary:      riepilogoSalvato(&r),
			OutputPruned: r.OutputPruned,
		})
	}
	return summaries, nil
}

// GetRun restituisce il dettaglio di un'esecuzione, con l'esito di ogni nodo.
func (s *Service) GetRun(runID uint) (*dto.RunResponse, error) {
	var run model.WorkflowRun
	if err := s.db.Preload("NodeRuns", nodeRunInOrdine).First(&run, runID).Error; err != nil {
		return nil, err
	}
	return toRunResponse(&run), nil
}

// nodeRunInOrdine carica i NodeRun nell'ordine in cui sono stati salvati,
// che è quello di Results: senza ORDER BY, Postgres e MySQL non lo
// garantiscono.
func nodeRunInOrdine(db *gorm.DB) *gorm.DB { return db.Order("id") }

// fineRun è l'ultimo aggiornamento di un run concluso: l'esito si salva una
// volta sola, alla fine. Nil per un run ancora in corso.
func fineRun(run *model.WorkflowRun) *time.Time {
	if run.Status != model.RunSuccess && run.Status != model.RunFailed {
		return nil
	}
	t := run.UpdatedAt
	return &t
}

func toRunResponse(run *model.WorkflowRun) *dto.RunResponse {
	resp := &dto.RunResponse{
		ID: run.ID, WorkflowID: run.WorkflowID, Status: run.Status,
		Error: run.Error, StartedAt: run.CreatedAt, FinishedAt: fineRun(run), ResumedFrom: run.ResumedFrom,
		Params: valoriLeggibili(run), TriggerID: run.TriggerID,
		Summary: riepilogoSalvato(run), OutputPruned: run.OutputPruned,
		NodeRuns: []dto.NodeRunResponse{},
	}
	// Ingaggio/perimetro del run, letto dal Lancio salvato: la console mostra il
	// legame e segnala se l'ingaggio è cambiato dopo il lancio (§1.6).
	if l, ok := leggiLancio(run.Lancio); ok {
		resp.IngaggioID, resp.IngaggioVersione = l.IngaggioID, l.IngaggioVersione
	}
	for _, nr := range run.NodeRuns {
		var out json.RawMessage
		if nr.Output != "" {
			out = json.RawMessage(nr.Output)
		}
		resp.NodeRuns = append(resp.NodeRuns, dto.NodeRunResponse{
			NodeID: nr.NodeID, Status: nr.Status, Output: out, Error: nr.Error,
			Iterazione: nr.Iterazione, Reused: nr.Reused, DurationMs: nr.DurataMs,
			Policy: decisioneSalvata(nr.Policy),
		})
	}
	return resp
}

// valoriLeggibili sono i valori di un run per la risposta: illeggibili,
// restano fuori invece di far fallire la lettura.
func valoriLeggibili(run *model.WorkflowRun) map[string]any {
	v, _ := valoriDelRun(run)
	return v
}
