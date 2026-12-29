package flow

import (
	"context"
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
	"maps"
	"sync"
)

// suAsset lancia un run per host, AssetConcurrency alla volta, con l'host
// nel parametro param e gli altri valori da base. Ritorna quando sono finiti
// tutti, o quando ctx è annullato (i run in corso finiscono, i rimasti non
// partono).
func (s *Scheduler) suAsset(ctx context.Context, origine string, triggerID *uint, workflowID uint, base map[string]any, param string, host []string) {
	if _, ok := runctx.LancioDi(ctx); !ok && triggerID != nil {
		// Di solito lo segna fire (lancioDelTrigger), con chi ha creato
		// il trigger.
		ctx = runctx.ConLancio(ctx, runctx.Lancio{Soggetto: soggettoTrigger(*triggerID), Origine: policy.OrigineAssetTrigger})
	}
	n := min(max(s.AssetConcurrency, 1), len(host))
	coda := make(chan string)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range coda {
				if motivo := s.nonParte(triggerID, workflowID, h); motivo != "" {
					logger.LogInfo(fmt.Sprintf("workflow %d: run su %s non partito: %s", workflowID, h, motivo))
					continue
				}
				valori := maps.Clone(base)
				if valori == nil {
					valori = map[string]any{}
				}
				valori[param] = h
				if triggerID != nil {
					s.segnaAsset(*triggerID, h)
				}
				s.runPianificato(ctx, origine, triggerID, workflowID, valori)
			}
		}()
	}
invio:
	for _, h := range host {
		select {
		case coda <- h:
		case <-ctx.Done():
			break invio
		}
	}
	close(coda)
	wg.Wait()
}

// nonParte dice perché un run sull'host, già in coda, non deve più partire:
// fra la scelta degli asset e il run il trigger può essere stato cancellato,
// il workflow disabilitato, l'asset escluso. Vuoto se può partire.
func (s *Scheduler) nonParte(triggerID *uint, workflowID uint, host string) string {
	var wf model.Workflow
	if err := s.db.Select("id", "enabled", "team").First(&wf, workflowID).Error; err != nil {
		return "il workflow non c'è più"
	}
	if !wf.Enabled {
		return "il workflow è disabilitato"
	}
	if triggerID != nil {
		var t model.Trigger
		if err := s.db.Select("id", "enabled").First(&t, *triggerID).Error; err != nil || !t.Enabled {
			return "il trigger non c'è più"
		}
	}
	var n int64
	q := s.db.Model(&model.AssetMeta{}).Where("host = ? AND status = ?", host, model.AssetConfirmed)
	if wf.Team != "" {
		q = q.Where("team IN ?", []string{"", wf.Team})
	}
	if err := q.Count(&n).Error; err != nil || n == 0 {
		return "l'asset non è più confermato, o non è più del team del workflow"
	}
	return ""
}
