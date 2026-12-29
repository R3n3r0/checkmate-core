package flow

// Pulizia dei run vecchi.
//
// Ogni run tiene l'output completo di ogni nodo, e con i trigger sugli
// asset i run diventano migliaia: senza pulizia il database cresce senza
// limite. La pulizia toglie l'output dei nodi ai run più vecchi di Giorni,
// tenendo sempre gli ultimi Ultimi run di ogni workflow. Restano il run, gli
// esiti, gli errori, le durate e il riepilogo (riepilogo.go); i finding non
// si toccano, vivono nella loro tabella. Un run potato non si riprende e
// non si confronta.
//
// È idempotente: più istanze che la fanno girare insieme non si pestano i
// piedi.

import (
	"fmt"
	"sync"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"

	"gorm.io/gorm"
)

// Default della pulizia.
const (
	DefaultGiorniOutput = 30
	DefaultUltimiRun    = 20
	// runPerGiro è quanti run si potano per transazione.
	runPerGiro = 200
)

// Pulizia dice quali output dei run tenere.
type Pulizia struct {
	// Giorni: si pota l'output dei run iniziati da più di tanti giorni. 0
	// spegne la pulizia.
	Giorni int
	// Ultimi: gli ultimi run di ogni workflow tengono l'output anche se
	// sono vecchi.
	Ultimi int
}

// PotaOutput toglie l'output dei nodi ai run conclusi più vecchi di
// p.Giorni, tranne gli ultimi p.Ultimi di ogni workflow, e ritorna quanti
// run ha potato. Prima salva il riepilogo dei run che non l'hanno (i run di
// prima dei riepiloghi), finché l'output c'è.
func (s *Service) PotaOutput(p Pulizia, ora time.Time) (int, error) {
	if p.Giorni <= 0 {
		return 0, nil
	}
	limite := ora.Add(-time.Duration(p.Giorni) * 24 * time.Hour)
	var wfIDs []uint
	if err := s.db.Model(&model.WorkflowRun{}).Where("output_pruned = ? AND created_at < ?", false, limite).
		Distinct("workflow_id").Pluck("workflow_id", &wfIDs).Error; err != nil {
		return 0, err
	}
	potati := 0
	for _, wfID := range wfIDs {
		// Il più vecchio degli ultimi p.Ultimi: da lì in su si tiene tutto.
		var soglia []uint
		if p.Ultimi > 0 {
			if err := s.db.Model(&model.WorkflowRun{}).Where("workflow_id = ?", wfID).Order("id DESC").
				Offset(p.Ultimi-1).Limit(1).Pluck("id", &soglia).Error; err != nil {
				return potati, err
			}
			if len(soglia) == 0 {
				continue // il workflow ha meno di p.Ultimi run
			}
		}
		for {
			q := s.db.Model(&model.WorkflowRun{}).Where("workflow_id = ? AND output_pruned = ? AND created_at < ? AND status IN ?",
				wfID, false, limite, []model.RunStatus{model.RunSuccess, model.RunFailed})
			if len(soglia) > 0 {
				q = q.Where("id < ?", soglia[0])
			}
			var ids []uint
			if err := q.Order("id").Limit(runPerGiro).Pluck("id", &ids).Error; err != nil {
				return potati, err
			}
			if len(ids) == 0 {
				break
			}
			var senza []uint
			if err := s.db.Model(&model.WorkflowRun{}).Where("id IN ? AND (summary IS NULL OR summary = '')", ids).
				Pluck("id", &senza).Error; err != nil {
				return potati, err
			}
			for _, id := range senza {
				s.salvaRiepilogo(id, 0, true)
			}
			if err := s.db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Model(&model.NodeRun{}).Where("run_id IN ?", ids).UpdateColumn("output", "").Error; err != nil {
					return err
				}
				return tx.Model(&model.WorkflowRun{}).Where("id IN ?", ids).UpdateColumn("output_pruned", true).Error
			}); err != nil {
				return potati, err
			}
			potati += len(ids)
		}
	}
	return potati, nil
}

// MaxRiepiloghiArretrati è quanti run di prima dei riepiloghi ricevono il
// loro all'avvio, dai più recenti.
const MaxRiepiloghiArretrati = 500

// runAppenaConclusi: un run aggiornato da meno di tanto può essere ancora
// nella raccolta di fine run di un'altra istanza, che ne scrive il
// riepilogo da sé.
const runAppenaConclusi = 10 * time.Minute

// CompletaRiepiloghi calcola il riepilogo dei run conclusi che non l'hanno
// (quelli di prima dei riepiloghi), dai più recenti, al più max, finché
// hanno l'output. Ritorna quanti ne ha calcolati.
func (s *Service) CompletaRiepiloghi(max int) (int, error) {
	var ids []uint
	if err := s.db.Model(&model.WorkflowRun{}).
		Where("(summary IS NULL OR summary = '') AND output_pruned = ? AND status IN ? AND updated_at < ?", false,
			[]model.RunStatus{model.RunSuccess, model.RunFailed}, time.Now().Add(-runAppenaConclusi)).
		Order("id DESC").Limit(max).Pluck("id", &ids).Error; err != nil {
		return 0, err
	}
	for _, id := range ids {
		s.salvaRiepilogo(id, 0, true)
	}
	return len(ids), nil
}

// AvviaPulizia completa i riepiloghi arretrati e chiama PotaOutput subito e
// a ogni intervallo, in background, finché non si chiama la funzione
// ritornata. I riepiloghi si completano a ogni giro anche con la pulizia
// spenta: un run concluso da poco all'avvio lo riceve al giro dopo.
func (s *Service) AvviaPulizia(p Pulizia, ogni time.Duration) (ferma func()) {
	done := make(chan struct{})
	var once sync.Once
	go func() {
		t := time.NewTicker(ogni)
		defer t.Stop()
		// Un giro in più poco dopo l'avvio: i run conclusi da meno di
		// runAppenaConclusi all'avvio non aspettano il primo intervallo.
		ripasso := time.NewTimer(runAppenaConclusi + time.Minute)
		defer ripasso.Stop()
		for {
			if n, err := s.CompletaRiepiloghi(MaxRiepiloghiArretrati); err != nil {
				logger.LogErrorWithLine(err, "riepiloghi dei run di prima")
			} else if n > 0 {
				logger.LogInfo(fmt.Sprintf("riepilogo calcolato per %d run di prima dei riepiloghi", n))
			}
			if p.Giorni > 0 {
				if n, err := s.PotaOutput(p, time.Now()); err != nil {
					logger.LogErrorWithLine(err, "pulizia dell'output dei run vecchi")
				} else if n > 0 {
					logger.LogInfo(fmt.Sprintf("pulizia: tolto l'output dei nodi a %d run più vecchi di %d giorni", n, p.Giorni))
				}
			}
			select {
			case <-done:
				return
			case <-t.C:
			case <-ripasso.C:
			}
		}
	}()
	return func() { once.Do(func() { close(done) }) }
}
