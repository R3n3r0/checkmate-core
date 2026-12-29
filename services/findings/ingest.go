// Package findings persiste i finding prodotti dai workflow e ne tiene la
// storia: a fine run raccoglie i finding dagli output dei nodi, li confronta
// con quelli già noti per lo stesso workflow e registra cosa è comparso, cosa è
// cambiato, cosa è ricomparso e, se il run è riuscito, cosa è sparito.
package findings

import (
	"sync"
	"time"

	"gorm.io/gorm"
)

// MaxPerRun è il numero massimo di finding distinti salvati per run. Un plugin
// difettoso (o ostile) che ne emette milioni non deve riempire il database né
// tenere aperta una transazione per minuti.
const MaxPerRun = 10000

// chunk è la dimensione dei blocchi per le IN e gli insert multipli: sta
// sotto il limite di parametri di SQLite anche con molte colonne.
const chunk = 200

// Store legge e scrive i finding.
type Store struct {
	db *gorm.DB
	// locks serializza l'elaborazione dei run dello stesso workflow: un run
	// manuale e uno del cron che finiscono insieme creerebbero due volte lo
	// stesso finding e uno dei due fallirebbe sul vincolo di unicità.
	locks sync.Map // workflowID -> *sync.Mutex
	// now è l'orologio; i test lo sostituiscono.
	now func() time.Time
	// sla dà la politica di scadenza (SetSLA); nil = DefaultSLA.
	sla func() SLA
	// impronteRun risolve il filtro run_id (SetImpronteRun).
	impronteRun ImpronteRun
}

func NewStore(db *gorm.DB) *Store {
	return &Store{db: db, now: func() time.Time { return time.Now().UTC() }}
}

// RunStats riassume cosa ha fatto RecordRun.
type RunStats struct {
	Seen, New, Changed, Reopened, Resolved int
	// Skipped sono gli elementi scartati perché non validi, Overflow quelli
	// oltre MaxPerRun, Duplicates quelli con un fingerprint già visto nel run.
	Skipped, Overflow, Duplicates int
}

func (s *Store) lock(workflowID uint) func() {
	m, _ := s.locks.LoadOrStore(workflowID, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}
