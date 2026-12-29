package flow

import (
	"context"
	"errors"
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/metrics"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
	"time"

	"github.com/robfig/cron/v3"
	"gorm.io/gorm"
)

// checkInterval rifiuta le espressioni che scattano più spesso di MinInterval.
// Si misura la distanza fra le prossime attivazioni invece di interpretare
// l'espressione: copre allo stesso modo "@every 5s" e "* * * * *".
func (s *Scheduler) checkInterval(cronExpr string) error {
	sched, err := cron.ParseStandard(cronExpr)
	if err != nil {
		return fmt.Errorf("espressione cron non valida: %w", err)
	}
	if s.MinInterval <= 0 {
		return nil
	}
	prev := sched.Next(time.Now())
	for i := 0; i < 10; i++ {
		next := sched.Next(prev)
		if next.IsZero() {
			break
		}
		if next.Sub(prev) < s.MinInterval {
			return fmt.Errorf("l'espressione %q scatta ogni %s: il minimo è %s", cronExpr, next.Sub(prev), s.MinInterval)
		}
		prev = next
	}
	return nil
}

// schedule aggiunge il trigger al cron. Il job esegue il workflow collegato.
// Un trigger già pianificato resta com'è: Sincronizza e CreateTrigger
// possono arrivare insieme.
func (s *Scheduler) schedule(t model.Trigger) error {
	triggerID, workflowID := t.ID, t.WorkflowID
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[t.ID]; ok {
		return nil
	}
	entryID, err := s.cron.AddFunc(t.CronExpr, func() { s.fire(triggerID, workflowID, false) })
	if err != nil {
		return err
	}
	s.entries[t.ID] = scheduled{entry: entryID, workflowID: workflowID}
	return nil
}

// fire è il job di un trigger. Un workflow disabilitato non parte; uno che
// non esiste più toglie il proprio trigger dal cron. I run partono solo se
// questa istanza prende il turno del trigger (turni.go); forza è Fire.
func (s *Scheduler) fire(triggerID, workflowID uint, forza bool) {
	wf, err := s.service.load(workflowID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		logger.LogInfo(fmt.Sprintf("trigger %d: workflow %d non esiste più, rimosso dal cron", triggerID, workflowID))
		s.unschedule(triggerID)
		return
	}
	if err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("trigger %d: lettura workflow %d", triggerID, workflowID))
		return
	}
	if !wf.Enabled {
		logger.LogInfo(fmt.Sprintf("trigger %d: workflow %d disabilitato, salto", triggerID, workflowID))
		return
	}

	var t model.Trigger
	if err := s.db.First(&t, triggerID).Error; err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("trigger %d: lettura del trigger", triggerID))
		return
	}
	rilascia := s.prendiTurno(&t, forza)
	if rilascia == nil {
		logger.LogInfo(fmt.Sprintf("trigger %d: scatto preso da un'altra istanza, salto", triggerID))
		return
	}
	defer rilascia()
	id := triggerID
	if t.AssetParam == "" {
		logger.LogInfo(fmt.Sprintf("trigger %d: avvio workflow %d", triggerID, workflowID))
		s.runPianificato(runctx.ConLancio(s.ctx, lancioDelTrigger(&t, policy.OrigineCron)), metrics.OrigineCron, &id, workflowID, t.Valori())
		return
	}

	sel := &dto.TriggerAssets{Param: t.AssetParam, Tag: t.AssetTag, Criticality: t.AssetCriticality}
	host, oltre, err := s.assetScelti(sel, &id, workflowID)
	if err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("trigger %d: lettura degli asset", triggerID))
		return
	}
	logger.LogInfo(fmt.Sprintf("trigger %d: avvio workflow %d su %d asset, %d alla volta", triggerID, workflowID, len(host), max(s.AssetConcurrency, 1)))
	if oltre > 0 {
		logger.LogInfo(fmt.Sprintf("trigger %d: %d asset oltre il limite di %d, al prossimo scatto", triggerID, oltre, s.MaxAssetsPerFire))
	}
	ctx, chiudi := s.avviaGiro(s.scatti, triggerID)
	defer chiudi()
	s.suAsset(runctx.ConLancio(ctx, lancioDelTrigger(&t, policy.OrigineAssetTrigger)), metrics.OrigineCron, &id, workflowID, t.Valori(), t.AssetParam, host)
}

// runPianificato lancia un run in background (cron o esecuzione a mano
// sugli asset), con il suo timeout.
func (s *Scheduler) runPianificato(parent context.Context, origine string, triggerID *uint, workflowID uint, valori map[string]any) {
	// Il segno d'origine serve solo alle metriche (checkmate_runs_finished_total).
	ctx, cancel := metrics.ConOrigine(parent, origine), context.CancelFunc(func() {})
	// Chi lancia il run, per la policy: il trigger dal cron, se nessuno
	// (fire con lancioDelTrigger, RunSuAsset) l'ha già detto; qui il
	// trigger non dice chi l'ha creato.
	if _, ok := runctx.LancioDi(ctx); !ok {
		l := runctx.Lancio{Origine: policy.OrigineManuale}
		if triggerID != nil {
			l = runctx.Lancio{Soggetto: soggettoTrigger(*triggerID), Origine: policy.OrigineCron}
		}
		ctx = runctx.ConLancio(ctx, l)
	}
	if s.RunTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, s.RunTimeout)
	}
	defer cancel()
	if _, err := s.service.runDa(ctx, workflowID, valori, triggerID); err != nil {
		// Un ParametriError qui vuol dire che il workflow è cambiato dopo
		// la creazione del trigger: il messaggio dice cosa sistemare.
		chi := "esecuzione sugli asset"
		if triggerID != nil {
			chi = fmt.Sprintf("trigger %d", *triggerID)
		}
		logger.LogErrorWithLine(err, fmt.Sprintf("%s: esecuzione workflow %d fallita", chi, workflowID))
	}
}
