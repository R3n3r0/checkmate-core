package flow

// Turni dei trigger.
//
// Più istanze possono condividere lo stesso database (Postgres o MySQL):
// ognuna ha il suo cron con tutti i trigger abilitati, riallineato al
// database ogni SyncInterval, e allo scatto lancia i run solo l'istanza che
// prende il turno (model.TriggerLease). Con una sola istanza il turno c'è
// sempre: costa una UPDATE per scatto.
//
// Un trigger sugli asset lancia un run per asset, AssetConcurrency alla
// volta, partendo dagli asset che aspettano da più tempo
// (model.TriggerAssetRun): se gli asset sono più di MaxAssetsPerFire, lo
// scatto dopo prende quelli rimasti fuori. Lo stesso giro, senza trigger e
// in background, lo fa RunSuAsset per un'esecuzione a mano.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"

	"github.com/robfig/cron/v3"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Valori di default dei turni.
const (
	DefaultAssetConcurrency = 4
	DefaultSyncInterval     = 30 * time.Second
	// DurataTurno è quanto vale un turno non rinnovato: chi lo tiene lo
	// rinnova ogni terzo, un'istanza morta lo lascia libero dopo al più
	// questo tempo.
	DurataTurno = 2 * time.Minute
)

// ErrLottoInCorso: un'esecuzione a mano sugli asset dello stesso workflow
// gira già.
var ErrLottoInCorso = errors.New("un'esecuzione sugli asset di questo workflow è già in corso")

// mai è il valore iniziale dei tempi di un turno: prima di qualunque scatto.
var mai = time.Unix(0, 0).UTC()

// nomeIstanza identifica questo processo fra quelli che condividono il
// database: host, pid e un pezzo casuale (due container possono avere lo
// stesso pid).
func nomeIstanza() string {
	h, _ := os.Hostname()
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	n := fmt.Sprintf("%s/%d/%x", h, os.Getpid(), b)
	if len(n) > 100 {
		n = n[len(n)-100:]
	}
	return n
}

// periodo è la distanza fra i prossimi due scatti di un'espressione cron, 0
// se non si calcola.
func periodo(expr string, ora time.Time) time.Duration {
	sched, err := cron.ParseStandard(expr)
	if err != nil {
		return 0
	}
	a := sched.Next(ora)
	b := sched.Next(a)
	if a.IsZero() || b.IsZero() {
		return 0
	}
	return b.Sub(a)
}

// prendiTurno prova a prendere il turno del trigger. Ritorna la funzione che
// lo rilascia, o nil se lo scatto tocca a un'altra istanza (o il database
// non risponde). forza salta il controllo sullo scatto precedente: è Fire,
// "esegui adesso", che non è uno scatto del cron.
func (s *Scheduler) prendiTurno(t *model.Trigger, forza bool) func() {
	ora := time.Now().UTC()
	riga := model.TriggerLease{TriggerID: t.ID, StartedAt: mai, LockedUntil: mai}
	if err := s.db.Clauses(clause.OnConflict{DoNothing: true}).Create(&riga).Error; err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("trigger %d: turno", t.ID))
		return nil
	}
	q := s.db.Model(&model.TriggerLease{}).Where("trigger_id = ? AND locked_until < ?", t.ID, ora)
	if p := periodo(t.CronExpr, ora); p > 0 && !forza {
		q = q.Where("started_at <= ?", ora.Add(-p/2))
	}
	res := q.Updates(map[string]any{"owner": s.istanza, "started_at": ora, "locked_until": ora.Add(DurataTurno)})
	if res.Error != nil {
		logger.LogErrorWithLine(res.Error, fmt.Sprintf("trigger %d: turno", t.ID))
		return nil
	}
	if res.RowsAffected == 0 {
		return nil
	}
	mio := s.db.Model(&model.TriggerLease{}).Where("trigger_id = ? AND owner = ?", t.ID, s.istanza).Session(&gorm.Session{})
	fine := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tk := time.NewTicker(DurataTurno / 3)
		defer tk.Stop()
		for {
			select {
			case <-fine:
				return
			case <-tk.C:
				if err := mio.Update("locked_until", time.Now().UTC().Add(DurataTurno)).Error; err != nil {
					logger.LogErrorWithLine(err, fmt.Sprintf("trigger %d: rinnovo del turno", t.ID))
				}
			}
		}
	}()
	return func() {
		close(fine)
		wg.Wait()
		if err := mio.Update("locked_until", mai).Error; err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("trigger %d: rilascio del turno", t.ID))
		}
	}
}

// Sincronizza allinea il cron ai trigger abilitati del database: pianifica
// quelli creati da un'altra istanza, toglie quelli cancellati.
func (s *Scheduler) Sincronizza() {
	var triggers []model.Trigger
	if err := s.db.Where("enabled = ?", true).Find(&triggers).Error; err != nil {
		logger.LogErrorWithLine(err, "sincronizzazione dei trigger")
		return
	}
	attivi := make(map[uint]bool, len(triggers))
	for _, t := range triggers {
		attivi[t.ID] = true
		if err := s.schedule(t); err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("pianificazione trigger %d", t.ID))
		}
	}
	s.mu.Lock()
	var via []uint
	for id := range s.entries {
		if !attivi[id] {
			via = append(via, id)
		}
	}
	s.mu.Unlock()
	for _, id := range via {
		s.unschedule(id)
	}
}

// sincronizzaOgni chiama Sincronizza a ogni intervallo finché lo scheduler
// non si ferma.
func (s *Scheduler) sincronizzaOgni(ogni time.Duration) {
	defer s.bg.Done()
	tk := time.NewTicker(ogni)
	defer tk.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tk.C:
			s.Sincronizza()
		}
	}
}
