// Package policystore tiene le regole di policy scritte dalla console
// (docs/DESIGN-POLICY.md §5 e §6, passi 5 e 6): le valida, le salva nella
// tabella policy_rules e le tiene in memoria, così che decidere un nodo
// costi una lettura in memoria e non una query. Con le regole tiene le
// modalità del controllo dei bersagli per team (policy_target_modes,
// ModalitaTeam), con la stessa versione e la stessa cache.
//
// Insieme unisce le regole delle variabili d'ambiente (policy.DaAmbiente),
// rilette a ogni chiamata come prima, con quelle del DB abilitate. Le regole
// del DB si ricaricano:
//
//   - subito dopo ogni scrittura fatta da questa istanza;
//   - al massimo ogni Intervallo per le scritture di altre istanze: un
//     controllo in background legge la riga di versione (Versione, nella
//     tabella settings) e ricarica le regole solo se è cambiata. Ogni
//     scrittura cambia la versione nella stessa transazione, con un valore
//     casuale: niente orologi da confrontare fra istanze, e una
//     cancellazione si vede come una modifica.
//
// Se il DB non risponde a un ricaricamento si tengono le ultime regole e
// modalità note e si logga. Se all'avvio non si caricano, le regole del DB
// non ci sono (restano le variabili), le modalità non si conoscono
// (policy.ModalitaNonLette: i nodi che il controllo dei bersagli
// guarderebbe partono con la decisione in sola registrazione) e l'errore si
// logga in modo visibile; finché non si caricano, ogni decisione riprova (al
// massimo una volta al secondo) e il controllo in background anche. La
// scelta è in DESIGN-POLICY.md §9.
//
// Il package sta fuori da services/policy, che resta di sola libreria
// standard perché lo importano i plugin.
package policystore

import (
	"errors"
	"strings"
	"time"

	"go-va-continous-scanner/services/policy"
)

// Limiti.
const (
	MaxRegole      = 200
	MaxNome        = 100
	MaxDescrizione = 500
	MaxSegreti     = 25
	// MaxAmbiti sono le voci di Targets di una regola "consenti".
	MaxAmbiti = 256
	// MaxFinestre sono le finestre temporali di una regola.
	MaxFinestre = 20
	// Intervallo è ogni quanto si guarda se un'altra istanza ha cambiato le
	// regole.
	Intervallo = 30 * time.Second
	// riprovaOgni è il minimo fra due tentativi di caricare le regole mai
	// caricate, quando a chiederle è una decisione.
	riprovaOgni = time.Second
)

// Versione è il nome della riga di settings con la versione delle regole.
const Versione = "policy_rules_version"

// EnvFailClosed accende il blocco dell'avvio quando il primo Carica()
// fallisce. Di default è spento (fail-open, comportamento storico): l'avvio
// prosegue con le sole regole delle variabili d'ambiente finché il DB non
// risponde (DESIGN-POLICY.md §9, docs/MESSA-IN-PRODUZIONE.md §4). Acceso, un
// DB non raggiungibile all'avvio ferma il server invece di lasciarlo girare
// senza le regole del DB nella finestra iniziale.
const EnvFailClosed = "POLICY_FAIL_CLOSED"

// FailClosed dice se EnvFailClosed è acceso. Valgono "1", "true", "yes" e
// "on" (maiuscole o minuscole); qualsiasi altro valore, vuoto compreso,
// lascia il default fail-open.
func FailClosed(getenv func(string) string) bool {
	switch strings.ToLower(strings.TrimSpace(getenv(EnvFailClosed))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// SeparatoreFinestre separa le finestre nella colonna Windows: il testo
// canonico di una finestra non lo contiene mai.
const SeparatoreFinestre = ";"

// Prefisso apre l'ID nella decisione di una regola del DB: "db:<id>".
const Prefisso = policy.OrigineDB + ":"

// ErrNonValido è un errore della richiesta (400).
var ErrNonValido = errors.New("regola non valida")

// ErrModalitaNonValida è un errore della richiesta di una modalità (400).
var ErrModalitaNonValida = errors.New("modalità non valida")

// ApplicaDisponibile dice se la modalità "applica" si può scegliere. È stata
// false nel passo 6 di DESIGN-POLICY.md, quando il controllo dei bersagli
// dichiarati era solo un avviso (si aggirava con le connessioni decise dal
// plugin); dal passo 6b gli ambiti arrivano anche a netguard, che li
// applica alle connessioni vere. Resta come interruttore: a false
// ImpostaModalita rifiuta "applica" (ErrApplicaNonDisponibile) e una riga
// "applica" del DB vale "registra".
const ApplicaDisponibile = true

// ErrApplicaNonDisponibile: "applica" non si può scegliere (400), con
// ApplicaDisponibile a false.
var ErrApplicaNonDisponibile = errors.New("applica non è disponibile in questa versione: usa \"registra\"")

// ErrSolaLettura: la regola è delle variabili d'ambiente.
var ErrSolaLettura = errors.New("la regola viene dalle variabili d'ambiente ed è in sola lettura: si cambia nella configurazione del server")

// OriginiNote sono le origini di un lancio a cui una regola può riferirsi,
// nell'ordine in cui si mostrano.
var OriginiNote = []string{policy.OrigineManuale, policy.OrigineCron, policy.OrigineAssetTrigger, policy.OrigineAPI, policy.OrigineAgente, policy.OriginePlanner}

// Richiesta è una regola da creare o da sostituire.
type Richiesta struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Team è "*" o il nome di un team.
	Team        string   `json:"team"`
	ExceptTeams []string `json:"except_teams"`
	Secrets     []string `json:"secrets"`
	Effects     []string `json:"effects"`
	Origins     []string `json:"origins"`
	// Windows sono le finestre temporali ("lun-ven 08:00-19:00
	// Europe/Rome", sintassi di policy.ParseFinestra): la regola vale solo
	// quando l'ora cade in almeno una, o con OutsideWindows in nessuna.
	// Vuota, sempre.
	Windows        []string `json:"windows"`
	OutsideWindows bool     `json:"outside_windows"`
	// IncludeShared estende una regola con team "*" ai workflow comuni.
	IncludeShared bool `json:"include_shared"`
	// Outcome è l'esito: "nega" (anche se vuoto), "approvazione" (stesse
	// condizioni di una "nega": il nodo aspetta un'approvazione), o
	// "consenti" per un ambito autorizzato, con Targets.
	Outcome string `json:"outcome"`
	// Targets sono gli ambiti autorizzati di una regola "consenti".
	Targets []string `json:"targets"`
	// Enabled, se assente, è vero alla creazione e resta com'era
	// nell'aggiornamento.
	Enabled *bool `json:"enabled"`
}
