package flow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/policy/nodo"
	"time"
)

// decidiNodo costruisce la richiesta del nodo n (nodo.Richiesta, con il
// manifest e SenzaAmbiti dell'entry e del registry, vuota se il plugin non
// c'è più) e la fa
// decidere a regole: quelle delle variabili d'ambiente, rilette a ogni nodo
// come faceva il controllo di PLUGIN_SECRET_TEAMS, e quelle del DB. I
// bersagli si estraggono solo se la decisione li guarda
// (policy.Insieme.GuardaBersagli: qualche team non è in modalità off), dalla
// config e dagli ingressi (nodo.ValoriDegliIngressi, che chi chiama legge
// solo allora); ingressiIncompleti dice che la loro raccolta si è fermata
// prima di vederli tutti: la richiesta è allora BersagliIncompleti. Il
// motivo registrato dice anche quanti bersagli sono rimasti fuori dal
// tetto; quello della decisione ritornata no, così l'errore di un nodo
// negato resta quello di prima. ora è il momento della decisione, con cui
// si valutano le finestre delle regole (zero: adesso): l'hook passa quello
// del suo orologio (Service.adesso), cioè l'ora in cui il nodo parte
// davvero, non quella del lancio.
func decidiNodo(ctx context.Context, regole *policy.Insieme, ora time.Time, wfID uint, n model.Node, e pluginhost.Entry, config json.RawMessage, ingressi []nodo.Valore, ingressiIncompleti bool) (policy.Decisione, string) {
	d, motivo, _, _ := decidiNodoConBersagli(ctx, regole, nil, ora, wfID, n, e, config, ingressi, ingressiIncompleti)
	return d, motivo
}

// Ingaggi è ciò che il flow usa dello store degli ingaggi/perimetro
// (services/engagementstore) per legare un run al suo ingaggio
// (docs/DESIGN-AUDIT-PRODOTTO.md §1.4/§1.6). *engagementstore.Store la
// soddisfa; l'avvio la collega con UsaIngaggi.
type Ingaggi interface {
	// Ingaggio ritorna l'ingaggio attivo id proiettato in policy.Ingaggio
	// (id 0 ⇒ nil, nil). Un errore è FAIL-CLOSED: un nodo offensivo legato a
	// quell'ingaggio non parte.
	Ingaggio(id uint) (*policy.Ingaggio, error)
}

// risolviIngaggio risolve l'ingaggio id del run con lo store collegato. id 0
// (run non legato) è nil, nil: la decisione è identica a prima dell'ingaggio.
// Un run legato a un ingaggio senza store collegato è un errore (fail-closed:
// un server che non conosce gli ingaggi non fa agire un run che vive in uno).
func (s *Service) risolviIngaggio(id uint) (*policy.Ingaggio, error) {
	if id == 0 {
		return nil, nil
	}
	if s.ingaggi == nil {
		return nil, fmt.Errorf("il run è legato all'ingaggio %d ma questo server non conosce gli ingaggi", id)
	}
	return s.ingaggi.Ingaggio(id)
}

// decidiNodoConBersagli è decidiNodo che ritorna anche i bersagli raccolti
// (raccolta) e se si sono raccolti: un'approvazione (approvazioneDelNodo) li
// riusa invece di rifarli. ingaggi risolve l'ingaggio del run (nil se il flow
// non ne ha collegati, o per decidiNodo): con un ingaggio il perimetro, le
// finestre e la soglia di intrusività confluiscono nello stadio dell'ingaggio
// di policy.Decidi. FAIL-CLOSED TOTALE: se l'ingaggio del run non si legge
// (store muto, ingaggio non attivo o malformato), NESSUN nodo parte — nemmeno
// uno passivo di sola lettura. Un run vive dentro un ingaggio: senza il
// perimetro confermato non c'è confinamento (anche la ricognizione passiva
// apre connessioni), e il principio è che non si agisce fuori da un perimetro
// approvato. I nodi riprendono appena l'ingaggio torna leggibile.
func decidiNodoConBersagli(ctx context.Context, regole *policy.Insieme, ingaggi func(uint) (*policy.Ingaggio, error), ora time.Time, wfID uint, n model.Node, e pluginhost.Entry, config json.RawMessage, ingressi []nodo.Valore, ingressiIncompleti bool) (d policy.Decisione, motivo string, raccolta nodo.Raccolta, raccolti bool) {
	m := e.Manifest
	r := nodo.Richiesta(ctx, nodo.Chiamata{WorkflowID: wfID, NodoID: n.ID, PluginID: n.PluginID, Manifest: m, Config: config, SenzaAmbiti: e.SenzaAmbiti, Ora: ora})
	if ingaggi != nil && r.IngaggioID != 0 {
		ig, err := ingaggi(r.IngaggioID)
		if err != nil {
			// Fail-closed totale: senza il perimetro confermato dell'ingaggio
			// nessun nodo parte, passivo compreso. Degradare il passivo alla sola
			// policy di base rilascerebbe il perimetro approvato (un nodo di
			// ricognizione raggiungerebbe host fuori ingaggio mentre lo store è
			// muto o l'ingaggio è sospeso).
			d = policy.Decisione{
				Esito:  policy.EsitoNega,
				Regola: fmt.Sprintf("%s%d", policy.PrefissoRegolaIngaggio, r.IngaggioID),
				Motivo: fmt.Sprintf("il nodo non parte: l'ingaggio #%d del run non si legge (fail-closed): %v", r.IngaggioID, err),
			}
			return d, d.Motivo, raccolta, raccolti
		}
		r.Ingaggio = ig
	}
	// I bersagli servono allo stadio dell'ingaggio (il perimetro) anche quando
	// nessuna modalità del controllo dei bersagli li guarda.
	if regole.GuardaBersagli() || r.Ingaggio != nil {
		raccolta, raccolti = nodo.Bersagli(config, m.ConfigSchema, ingressi, ingressiIncompleti), true
		raccolta.Nella(&r)
	}
	d = regole.Decidi(r)
	return d, raccolta.Motivo(d.Motivo), raccolta, raccolti
}

// modoNetguard è la modalità degli ambiti della decisione per il registro,
// "" senza. Per un'approvazione è quella con cui il nodo parte se
// approvato.
func modoNetguard(d policy.Decisione) string {
	if scope := nodo.NetScope(consentita(d)); scope != nil {
		return scope.Mode
	}
	return ""
}

// consentita è la decisione con cui parte un nodo la cui approvazione è
// stata data: gli stessi ambiti per netguard, con l'esito che li passa.
func consentita(d policy.Decisione) policy.Decisione {
	if d.Esito == policy.EsitoApprovazione {
		d.Esito = policy.EsitoConsenti
	}
	return d
}

// esitoDelNodo traduce la decisione nell'errore che ferma il nodo, nil se il
// nodo parte. Per una negazione il testo è il Motivo, lo stesso di
// segreti.AmmessoAlTeam prima della policy. L'approvazione non passa da
// qui (approvazioneDelNodo): un esito sconosciuto ferma il nodo invece di
// farlo partire.
func esitoDelNodo(d policy.Decisione) error {
	switch d.Esito {
	case policy.EsitoConsenti:
		return nil
	case policy.EsitoNega:
		return errors.New(d.Motivo)
	}
	return fmt.Errorf("la policy ha dato l'esito %q (regola %s), che questa versione non gestisce: il nodo non parte", d.Esito, d.Regola)
}
