package approvals

// Richieste di approvazione aperte dalla policy (docs/DESIGN-POLICY.md §3.3
// punto 3, §6 passo 7).
//
// Una regola con esito "approvazione" che si applica a un nodo non lo fa
// partire: il gancio prima di services/flow chiama ChiediPerPolicy, che apre
// una richiesta come quelle di approval-gate (stessa tabella, stessa pagina,
// stessa decisione dalla console, stessa scadenza) e ritorna un Attesa: il
// run va WAITING e prosegue con flow.Service.Prosegui quando qualcuno decide.
// Alla ripresa il gancio rifà la decisione e, se chiede ancora
// l'approvazione, richiama ChiediPerPolicy: approvata, il nodo parte;
// rifiutata o scaduta, il nodo fallisce. Le differenze da approval-gate:
//
//   - la richiesta vale per un run (non per la catena delle riprese: una
//     ripresa è un run nuovo e chiede di nuovo), un nodo e un giro del ciclo
//     (Iterazione), e per l'impronta della richiesta di policy (config,
//     bersagli, plugin, nodo, giro: la calcola flow). Con un'impronta
//     diversa la richiesta vecchia si annulla e se ne apre una nuova;
//   - chi ha lanciato il run (RequestedBy: la persona o il token e chi ha
//     creato il token API, o chi ha creato il trigger; in una ripresa anche
//     chi ha lanciato i run della catena) non la può decidere: niente
//     auto-approvazione. Per questo non ha link firmati, che decidono per
//     chiunque li riceva, e non ha elenco di approvatori: decide un operator
//     o un admin dalla console;
//   - alla scadenza il nodo fallisce (on_timeout fail);
//   - approvata, vale ValiditaPolicy (24 ore) da quando è stata decisa: se
//     il gancio la ritrova più tardi, se ne apre una nuova;
//   - può stare dentro un ciclo (Attesa.NeiCicli): il run prosegue solo
//     quando sono decise tutte le richieste aperte dei giri in attesa
//     (avvia), perché alla prosecuzione un ciclo riparte da capo.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/identita"
	"go-va-continous-scanner/services/runctx"
)

// ScadenzaPolicy è quanto resta aperta una richiesta della policy: la
// stessa scadenza predefinita di approval-gate.
const ScadenzaPolicy = DefaultTimeoutOre * time.Hour

// ValiditaPolicy è quanto vale una richiesta della policy approvata, da
// quando è stata decisa (decided_at): il nodo parte se il gancio la ritrova
// entro questo tempo. Oltre (un run fermo in attesa di altri giri o di
// altre richieste, una prosecuzione arrivata tardi) si chiede di nuovo:
// chi ha approvato ieri non ha approvato quello che il nodo fa domani, in
// una rete che nel frattempo è cambiata.
const ValiditaPolicy = 24 * time.Hour

// Richiedenti sono chi ha lanciato il run del lancio l, e non decide le
// richieste che la policy apre per i suoi nodi: l.Richiedenti (la persona o
// il token del lancio con chi ha creato il token API, chi ha creato il
// trigger, in una ripresa quelli del run ripreso, identita.Ignoto per un
// trigger creato prima che lo si salvasse) o, in un lancio salvato prima
// del campo, l'identità ricavata dal Soggetto. Vuoto per un lancio senza
// credenziali: nessuno da escludere.
func Richiedenti(l runctx.Lancio) []identita.Identita {
	if len(l.Richiedenti) > 0 {
		return l.Richiedenti
	}
	if i := identita.DiSoggetto(l.Soggetto.Tipo, l.Soggetto.Nome); !i.Vuota() {
		return []identita.Identita{i}
	}
	return nil
}

// RichiestaPolicy è la richiesta di approvazione che la policy apre per un
// nodo.
type RichiestaPolicy struct {
	// Run è il run del contesto (runctx.RunDi): ID, workflow, catena e
	// lancio.
	Run        runctx.Run
	NodoID     uint
	Iterazione string
	// Titolo e Motivo sono quelli che vede chi decide: il nodo e il motivo
	// della decisione.
	Titolo, Motivo string
	// Regola è l'ID della regola che chiede l'approvazione.
	Regola string
	// Riassunto è il JSON di ciò su cui si decide (regola, nodo, plugin,
	// config, bersagli), al massimo qualche KiB.
	Riassunto string
	// Impronta è lo sha256 della richiesta di policy: la richiesta vale
	// solo per quella.
	Impronta string
}

// EsitoPolicy è lo stato della richiesta di un nodo.
type EsitoPolicy struct {
	ID       uint
	Stato    model.ApprovalStatus
	DecisaDa string
	Scade    time.Time
}

// ErrNonDisponibili: il server non ha il servizio delle approvazioni.
var ErrNonDisponibili = errors.New("approvazioni non disponibili in questo server")

// ChiediPerPolicy ritrova o apre la richiesta del nodo r.NodoID nel giro
// r.Iterazione del run r.Run. Approvata con la stessa impronta da non più di
// ValiditaPolicy: esito approved, errore nil, e il nodo parte; da più
// tempo se ne apre una nuova. Ancora aperta, o aperta ora: un
// *Attesa (il run va WAITING). Rifiutata o scaduta: un errore con il motivo,
// e il nodo fallisce. Le richieste ancora aperte dello stesso nodo e giro
// nei run che questo riprende si annullano: una ripresa chiede di nuovo.
func (s *Servizio) ChiediPerPolicy(ctx context.Context, r RichiestaPolicy) (EsitoPolicy, error) {
	if s == nil || s.Store == nil {
		return EsitoPolicy{}, ErrNonDisponibili
	}
	if err := ctx.Err(); err != nil {
		return EsitoPolicy{}, err
	}
	run := r.Run
	if len(run.Catena) > 1 {
		if err := s.Store.annullaPolicyPrima(run.Catena[1:], r.NodoID, r.Iterazione,
			fmt.Sprintf("superata dal run %d, che riprende questo: la policy chiede di nuovo", run.ID)); err != nil {
			return EsitoPolicy{}, errors.New("annullamento delle richieste di approvazione vecchie fallito")
		}
	}
	a, err := s.Store.ultimaPolicy(run.ID, r.NodoID, r.Iterazione)
	if err != nil {
		return EsitoPolicy{}, errors.New("lettura delle richieste di approvazione fallita")
	}
	if a != nil && a.Status == model.ApprovalPending && !s.now().Before(a.ExpiresAt) {
		// Scaduta ma non ancora chiusa dal controllo periodico.
		if _, err := s.Store.decidi(a.ID, model.ApprovalExpired, "scadenza", ViaScadenza, "", false); err != nil {
			return EsitoPolicy{}, errors.New("chiusura della richiesta scaduta fallita")
		}
		if a, err = s.Store.Get(a.ID); err != nil {
			return EsitoPolicy{}, errors.New("lettura della richiesta di approvazione fallita")
		}
	}
	if a != nil && a.InputHash != r.Impronta {
		// La config, i bersagli o il plugin sono cambiati: l'approvazione
		// data (o da dare) era per un'altra richiesta.
		if a.Status == model.ApprovalPending {
			if err := s.Store.annulla(a.ID, "la richiesta di policy del nodo è cambiata (config, bersagli o plugin): aperta una richiesta nuova"); err != nil {
				return EsitoPolicy{}, errors.New("annullamento della richiesta di approvazione fallito")
			}
		}
		a = nil
	}
	if a != nil && a.Status == model.ApprovalApproved && (a.DecidedAt == nil || s.now().Sub(*a.DecidedAt) > ValiditaPolicy) {
		// Approvata da più di ValiditaPolicy (o senza data della
		// decisione, che non dovrebbe capitare): non vale più, se ne apre
		// una nuova. La vecchia resta approvata, per l'audit.
		a = nil
	}
	if a == nil {
		return s.apriPerPolicy(r)
	}
	es := EsitoPolicy{ID: a.ID, Stato: a.Status, DecisaDa: a.DecidedBy, Scade: a.ExpiresAt}
	switch a.Status {
	case model.ApprovalPending:
		return es, &Attesa{ID: a.ID, Scade: a.ExpiresAt, NeiCicli: true}
	case model.ApprovalApproved:
		return es, nil
	case model.ApprovalRejected:
		m := fmt.Sprintf("la richiesta di approvazione %d chiesta dalla policy (regola %s) è stata rifiutata da %s", a.ID, a.Rule, a.DecidedBy)
		if a.Comment != "" {
			m += ": " + a.Comment
		}
		return es, errors.New(m)
	case model.ApprovalExpired:
		return es, fmt.Errorf("la richiesta di approvazione %d chiesta dalla policy (regola %s) è scaduta senza decisione: il nodo non parte", a.ID, a.Rule)
	}
	return es, fmt.Errorf("richiesta di approvazione %d in uno stato inatteso: %s", a.ID, a.Status)
}
