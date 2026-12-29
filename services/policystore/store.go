package policystore

import (
	"sync"
	"sync/atomic"
	"time"

	"go-va-continous-scanner/services/policy"

	"gorm.io/gorm"
)

// cache sono le regole del DB abilitate e le modalità, con la versione con
// cui si sono lette.
type cache struct {
	regole   *policy.Insieme
	versione string
}

// Store legge e scrive le regole e tiene in memoria quelle abilitate.
type Store struct {
	db  *gorm.DB
	now func() time.Time

	// stato sono le ultime regole caricate; nil finché non se ne carica
	// nessuna. Si legge senza lock a ogni decisione.
	stato atomic.Pointer[cache]
	// mu serializza i caricamenti e protegge i campi sotto.
	mu        sync.Mutex
	tentativo time.Time
	inErrore  bool

	// applica è ApplicaDisponibile; i test del package lo spengono per
	// provare l'interruttore.
	applica bool
}

// NewStore crea lo store, senza caricare nulla (Carica).
func NewStore(db *gorm.DB) *Store { return &Store{db: db, now: time.Now, applica: ApplicaDisponibile} }

// AccettaApplica dice se ImpostaModalita accetta "applica" e se una riga
// "applica" vale come tale (ApplicaDisponibile). La console lo legge da GET
// /api/admin/policy/modes.
func (s *Store) AccettaApplica() bool { return s != nil && s.applica }

// Insieme ritorna le regole delle variabili lette con getenv seguite da
// quelle del DB abilitate, con le modalità del controllo dei bersagli,
// dalla memoria. Uno store nil dà le sole variabili, come
// policy.DaAmbiente. Se le regole del DB non si sono mai caricate, prova a
// caricarle (al massimo una volta al secondo); se non ci riesce, alle
// variabili si unisce policy.ModalitaNonLette.
func (s *Store) Insieme(getenv func(string) string) *policy.Insieme {
	env := policy.DaAmbiente(getenv)
	if s == nil {
		return env
	}
	c := s.stato.Load()
	if c == nil {
		s.mu.Lock()
		if s.stato.Load() == nil && s.now().Sub(s.tentativo) >= riprovaOgni {
			_ = s.caricaLocked("decisione")
		}
		s.mu.Unlock()
		if c = s.stato.Load(); c == nil {
			return policy.Unisci(env, policy.ModalitaNonLette())
		}
	}
	return policy.Unisci(env, c.regole)
}

// Caricate dice se le regole del DB sono in memoria.
func (s *Store) Caricate() bool { return s != nil && s.stato.Load() != nil }

// Carica legge le regole dal DB, all'avvio. Un errore si logga in modo
// visibile e si ritorna: le regole del DB mancano finché un caricamento non
// riesce.
func (s *Store) Carica() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.caricaLocked("avvio")
}
