package flow

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"

	"github.com/robfig/cron/v3"
	"gorm.io/gorm"
)

// Scheduler traduce i Trigger persistiti in esecuzioni pianificate di workflow.
// Il vecchio cron "scan ogni minuto" diventa un caso di questo meccanismo
// generico: un Trigger cron collegato a un workflow.
type Scheduler struct {
	cron    *cron.Cron
	service *Service
	db      *gorm.DB

	mu      sync.Mutex
	entries map[uint]scheduled // triggerID -> entry cron

	// Limiti contro l'abuso del cron: ogni run può lanciare scansioni di rete,
	// e un "@every 1s" o cento trigger sullo stesso workflow trasformano lo
	// scanner in un generatore di traffico.
	MinInterval    time.Duration // distanza minima fra due attivazioni
	MaxPerWorkflow int           // trigger per workflow
	RunTimeout     time.Duration // durata massima di un run pianificato
	// MaxAssetsPerFire è quanti asset fa girare al massimo un trigger sugli
	// asset a ogni scatto: gli altri vengono allo scatto dopo (vedi
	// turni.go), e il log lo dice.
	MaxAssetsPerFire int
	// AssetConcurrency è quanti run sugli asset girano insieme, per uno
	// scatto o un'esecuzione a mano.
	AssetConcurrency int
	// SyncInterval è ogni quanto il cron si riallinea ai trigger del
	// database (quelli creati o cancellati da un'altra istanza); 0 spegne
	// il riallineamento.
	SyncInterval time.Duration

	istanza string // nome di questo processo nei turni
	ctx     context.Context
	ferma   context.CancelFunc
	bg      sync.WaitGroup

	lottiMu sync.Mutex
	lotti   map[uint]context.CancelFunc // workflow -> esecuzione a mano sugli asset in corso
	scatti  map[uint]context.CancelFunc // trigger -> scatto sugli asset in corso
}

type scheduled struct {
	entry      cron.EntryID
	workflowID uint
}

// Valori di default dei limiti del cron.
const (
	DefaultMinInterval    = time.Minute
	DefaultMaxPerWorkflow = 10
	DefaultRunTimeout     = time.Hour
	DefaultMaxAssets      = 200
)

func NewScheduler(db *gorm.DB, service *Service) *Scheduler {
	s := &Scheduler{
		// SkipIfStillRunning: se il run precedente dello stesso trigger non è
		// finito, il tick viene saltato invece di sovrapporre un altro run.
		cron:           cron.New(cron.WithChain(cron.SkipIfStillRunning(cron.DiscardLogger))),
		service:        service,
		db:             db,
		entries:        map[uint]scheduled{},
		MinInterval:    DefaultMinInterval,
		MaxPerWorkflow: DefaultMaxPerWorkflow,
		RunTimeout:     DefaultRunTimeout,

		MaxAssetsPerFire: DefaultMaxAssets,
		AssetConcurrency: DefaultAssetConcurrency,
		SyncInterval:     DefaultSyncInterval,

		istanza: nomeIstanza(),
		lotti:   map[uint]context.CancelFunc{},
		scatti:  map[uint]context.CancelFunc{},
	}
	s.ctx, s.ferma = context.WithCancel(context.Background())
	// Un workflow cancellato non deve lasciare voci fantasma nel cron.
	service.onDelete = s.UnscheduleWorkflow
	return s
}

// Start avvia il cron e il riallineamento ai trigger del database in
// background.
func (s *Scheduler) Start() {
	s.cron.Start()
	if s.SyncInterval > 0 {
		s.bg.Add(1)
		go s.sincronizzaOgni(s.SyncInterval)
	}
}

// Stop ferma il cron e le esecuzioni sugli asset: i run in corso finiscono
// (con il loro timeout), quelli non ancora partiti no. Attende tutto.
func (s *Scheduler) Stop() {
	s.ferma()
	ctx := s.cron.Stop()
	<-ctx.Done()
	s.bg.Wait()
}

// LoadEnabled pianifica tutti i trigger abilitati. Best-effort. Ritorna quanti
// ne ha pianificati.
func (s *Scheduler) LoadEnabled() int {
	var triggers []model.Trigger
	if err := s.db.Where("enabled = ?", true).Find(&triggers).Error; err != nil {
		logger.LogErrorWithLine(err, "lettura trigger")
		return 0
	}
	n := 0
	for _, t := range triggers {
		if err := s.schedule(t); err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("pianificazione trigger %d", t.ID))
			continue
		}
		n++
	}
	return n
}
