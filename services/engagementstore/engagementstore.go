// Package engagementstore tiene gli ingaggi/perimetro scritti dalla console
// (docs/DESIGN-AUDIT-PRODOTTO.md §1.3/§1.4): li valida, li salva nella tabella
// engagements e tiene in memoria quelli ATTIVI già proiettati in
// policy.Ingaggio, così che legare un run al suo ingaggio costi una lettura in
// memoria e non una query. È modellato su services/policystore/policystore.go:
// cache atomica versionata (versione in settings) e ricarica periodica; ogni
// scrittura cambia la versione nella stessa transazione, con un valore casuale,
// così un'altra istanza se ne accorge al controllo periodico.
//
// La differenza con policystore è il FAIL-CLOSED per l'offensivo (§1.4, §2.5):
// se l'ingaggio del run non si legge (DB muto, cache mai caricata, ingaggio non
// attivo o malformato), Ingaggio ritorna un errore e il flow non fa partire
// l'azione offensiva. Al contrario del default storico POLICY_FAIL_CLOSED (off,
// fail-open), qui l'assenza di lettura NON lascia passare: un run legato a un
// ingaggio è un run che agisce dentro un perimetro approvato da una persona, e
// senza quel perimetro l'offensivo non deve agire.
//
// Il package sta fuori da services/policy, che resta di sola libreria standard
// perché lo importano i plugin: qui vivono DB/store, lì i primitivi
// dell'ingaggio (policy.Ingaggio, ParseModelliIngaggio, ParseFinestreIngaggio,
// ParseLivelloIngaggio) e il matching deterministico (decidiIngaggio).
package engagementstore

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"go-va-continous-scanner/services/policy"

	"gorm.io/gorm"
)

// Limiti (stile policystore).
const (
	MaxIngaggi     = 500
	MaxNome        = 100
	MaxDescrizione = 500
	// MaxTargets sono le voci di Targets (il perimetro) di un ingaggio.
	MaxTargets = 256
	// MaxFinestre sono le finestre temporali di un ingaggio.
	MaxFinestre = 20
	// MaxSegreti sono i riferimenti NOME@host dell'ingaggio.
	MaxSegreti = 50
	// Intervallo è ogni quanto si guarda se un'altra istanza ha cambiato gli
	// ingaggi.
	Intervallo = 30 * time.Second
	// riprovaOgni è il minimo fra due tentativi di caricare la cache mai
	// caricata, quando a chiederla è una decisione.
	riprovaOgni = time.Second
)

// Versione è il nome della riga di settings con la versione degli ingaggi.
const Versione = "engagements_version"

// ErrNonValido è un errore della richiesta (400).
var ErrNonValido = errors.New("ingaggio non valido")

// ErrTransizione: un cambio di stato non ammesso (400).
var ErrTransizione = errors.New("transizione di stato non ammessa")

// ErrAutoApprovazione: chi crea un ingaggio non può approvarlo (§2.4).
var ErrAutoApprovazione = errors.New("chi crea l'ingaggio non può approvarlo: serve un'altra persona")

// cache sono gli ingaggi ATTIVI già proiettati, con la versione con cui si
// sono letti. Un ingaggio malformato non entra nella mappa: Ingaggio lo tratta
// come "non attivo", cioè fail-closed.
type cache struct {
	ingaggi  map[uint]*policy.Ingaggio
	versione string
}

// Store legge e scrive gli ingaggi e tiene in memoria quelli attivi.
type Store struct {
	db  *gorm.DB
	now func() time.Time

	// stato sono gli ultimi ingaggi caricati; nil finché non se ne carica
	// nessuno. Si legge senza lock a ogni decisione.
	stato atomic.Pointer[cache]
	// mu serializza i caricamenti e protegge i campi sotto.
	mu        sync.Mutex
	tentativo time.Time
	inErrore  bool
}

// NewStore crea lo store, senza caricare nulla (Carica).
func NewStore(db *gorm.DB) *Store { return &Store{db: db, now: time.Now} }

// Caricate dice se gli ingaggi del DB sono in memoria.
func (s *Store) Caricate() bool { return s != nil && s.stato.Load() != nil }
