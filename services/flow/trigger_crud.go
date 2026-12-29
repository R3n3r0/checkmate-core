package flow

import (
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/identita"
)

// CreateTrigger valida il workflow, persiste il trigger e lo pianifica.
func (s *Scheduler) CreateTrigger(workflowID uint, cronExpr string) (*model.Trigger, error) {
	return s.CreateTriggerCon(workflowID, dto.TriggerCreateRequest{CronExpr: cronExpr})
}

// CreateTriggerCon crea un trigger con i valori dei parametri e, se c'è, il
// selettore degli asset. I valori si controllano subito contro i parametri
// del workflow, e di nuovo a ogni scatto (il workflow può cambiare). autori
// sono chi lo crea (Trigger.CreatedBy; nessuno senza credenziali): la
// persona o il token e, per un token API, chi l'ha creato.
func (s *Scheduler) CreateTriggerCon(workflowID uint, req dto.TriggerCreateRequest, autori ...identita.Identita) (*model.Trigger, error) {
	cronExpr := req.CronExpr
	// Il workflow deve esistere.
	wf, err := s.service.load(workflowID)
	if err != nil {
		return nil, fmt.Errorf("workflow %d non trovato", workflowID)
	}
	if err := s.checkInterval(cronExpr); err != nil {
		return nil, err
	}
	sel, err := validaSelettore(req.Assets)
	if err != nil {
		return nil, err
	}
	params, err := validaValoriTrigger(wf, req.Params, sel)
	if err != nil {
		return nil, err
	}
	var count int64
	if err := s.db.Model(&model.Trigger{}).Where("workflow_id = ?", workflowID).Count(&count).Error; err != nil {
		return nil, err
	}
	if s.MaxPerWorkflow > 0 && int(count) >= s.MaxPerWorkflow {
		return nil, fmt.Errorf("il workflow %d ha già %d trigger: è il massimo consentito", workflowID, count)
	}
	trigger := model.Trigger{
		WorkflowID: workflowID,
		Type:       model.TriggerCron,
		CronExpr:   cronExpr,
		Enabled:    true,
		Params:     params,
		CreatedBy:  identita.Codifica(autori),
	}
	if sel != nil {
		trigger.AssetParam, trigger.AssetTag, trigger.AssetCriticality = sel.Param, sel.Tag, sel.Criticality
	}
	if err := s.db.Create(&trigger).Error; err != nil {
		return nil, err
	}
	if err := s.schedule(trigger); err != nil {
		// Espressione cron non valida: annulla la persistenza.
		s.db.Delete(&trigger)
		return nil, fmt.Errorf("espressione cron non valida: %w", err)
	}
	return &trigger, nil
}

// ListTriggers elenca i trigger di un workflow.
func (s *Scheduler) ListTriggers(workflowID uint) ([]model.Trigger, error) {
	var triggers []model.Trigger
	if err := s.db.Where("workflow_id = ?", workflowID).Find(&triggers).Error; err != nil {
		return nil, err
	}
	return triggers, nil
}

// DeleteTrigger de-pianifica e rimuove un trigger.
func (s *Scheduler) DeleteTrigger(triggerID uint) error {
	s.unschedule(triggerID)
	// Uno scatto sugli asset in corso si ferma: i run in coda non partono.
	s.fermaGiro(s.scatti, triggerID)
	if err := s.db.Delete(&model.Trigger{}, triggerID).Error; err != nil {
		return err
	}
	s.db.Where("trigger_id = ?", triggerID).Delete(&model.TriggerAssetRun{})
	s.db.Where("trigger_id = ?", triggerID).Delete(&model.TriggerLease{})
	return nil
}
