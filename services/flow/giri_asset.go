package flow

import (
	"context"
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/services/metrics"
	"go-va-continous-scanner/services/runctx"
	"time"
)

// avviaGiro registra un giro sugli asset (di un trigger o a mano) e ritorna
// il suo contesto e la funzione che lo chiude. Fermare il giro (StopSuAsset,
// DeleteTrigger) annulla il contesto: i run in corso si interrompono, quelli
// in coda non partono.
func (s *Scheduler) avviaGiro(giri map[uint]context.CancelFunc, id uint) (context.Context, func()) {
	ctx, cancel := context.WithCancel(s.ctx)
	s.lottiMu.Lock()
	giri[id] = cancel
	s.lottiMu.Unlock()
	return ctx, func() {
		cancel()
		s.lottiMu.Lock()
		delete(giri, id)
		s.lottiMu.Unlock()
	}
}

// fermaGiro annulla il giro id, se c'è. Ritorna se c'era.
func (s *Scheduler) fermaGiro(giri map[uint]context.CancelFunc, id uint) bool {
	s.lottiMu.Lock()
	cancel, ok := giri[id]
	s.lottiMu.Unlock()
	if ok {
		cancel()
	}
	return ok
}

// StopSuAsset ferma l'esecuzione a mano sugli asset del workflow. Ritorna
// false se non ce n'era una.
func (s *Scheduler) StopSuAsset(workflowID uint) bool {
	ok := s.fermaGiro(s.lotti, workflowID)
	if ok {
		logger.LogInfo(fmt.Sprintf("workflow %d: esecuzione sugli asset fermata", workflowID))
	}
	return ok
}

// RunSuAsset lancia in background un run del workflow per ogni asset
// confermato che il selettore sceglie, come uno scatto di un trigger sugli
// asset. I valori e il selettore si controllano subito; i run finiscono
// nello storico del workflow. Un workflow ha al più un'esecuzione a mano
// sugli asset alla volta. lancio è chi la chiede, per la policy dei run.
func (s *Scheduler) RunSuAsset(workflowID uint, dati map[string]any, sel *dto.TriggerAssets, lancio runctx.Lancio) (*dto.AssetRunResponse, error) {
	wf, err := s.service.load(workflowID)
	if err != nil {
		return nil, err
	}
	if sel == nil {
		return nil, errParam("assets: serve il parametro che riceve l'host dell'asset")
	}
	sel, err = validaSelettore(sel)
	if err != nil {
		return nil, err
	}
	if _, err := validaValoriTrigger(wf, dati, sel); err != nil {
		return nil, err
	}
	host, oltre, err := s.assetScelti(sel, nil, workflowID)
	if err != nil {
		return nil, err
	}
	resp := &dto.AssetRunResponse{Hosts: host, Skipped: oltre}
	if len(host) == 0 {
		return resp, nil
	}
	s.lottiMu.Lock()
	_, inCorso := s.lotti[workflowID]
	s.lottiMu.Unlock()
	if inCorso {
		return nil, ErrLottoInCorso
	}
	ctx, chiudi := s.avviaGiro(s.lotti, workflowID)
	logger.LogInfo(fmt.Sprintf("workflow %d: esecuzione a mano su %d asset (%d oltre il limite)", workflowID, len(host), oltre))
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		defer chiudi()
		s.suAsset(runctx.ConLancio(ctx, lancio), metrics.OrigineManuale, nil, workflowID, dati, sel.Param, host)
	}()
	return resp, nil
}

// Attendi aspetta che finiscano le esecuzioni a mano sugli asset (per i
// test).
func (s *Scheduler) Attendi() {
	for {
		s.lottiMu.Lock()
		n := len(s.lotti)
		s.lottiMu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
