// Package nodo costruisce la policy.Richiesta di un nodo dell'engine o di
// uno strumento chiamato dall'agente (docs/DESIGN-POLICY.md §6, passi 3 e
// 4): effetti dal manifest, team, workflow, soggetto e origine dal run del
// contesto, segreti dalla config, bersagli dai campi della config.
//
// Sta fuori da services/policy, che resta solo libreria standard perché lo
// importano i plugin, e fuori da services/flow, che importa i nodi built-in
// (l'agente compreso): qui lo importano tutti e due senza cicli. Gli
// ingressi dei nodi si leggono con ValoriDegliIngressi (ingressi.go); i
// valori, della config e degli ingressi, passano tutti da
// policy.BersaglioDi. L'agente passa le destinazioni già lette dagli
// argomenti con il perimetro, che le ha lette con la stessa funzione.
package nodo

import (
	"context"
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/segreti"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// MaxBersagli è quanti host distinti si raccolgono per nodo, fra config e
// valori passati da chi chiama: lo stesso tetto della richiesta
// (policy.MaxBersagli). Oltre, si contano come troncati nel motivo e la
// richiesta è policy.Richiesta.BersagliIncompleti.
const MaxBersagli = policy.MaxBersagli

// MaxVisite limita quanti valori si guardano in una config o negli
// ingressi di un nodo per trovarne gli host: un ingresso enorme non deve
// costare più del nodo.
const MaxVisite = 200000

// MaxProfondita è fino a che livello di annidamento si cercano gli host.
const MaxProfondita = 6

// Chiamata è ciò che serve di un nodo, o di uno strumento chiamato
// dall'agente, per la richiesta.
type Chiamata struct {
	// WorkflowID vale solo senza run nel contesto (i test): con un run si
	// usa quello del run.
	WorkflowID uint
	NodoID     uint
	PluginID   string
	Manifest   plugincontract.Manifest
	Config     json.RawMessage
	// Origine, se non vuota, prende il posto di quella del lancio: per
	// l'agente è policy.OrigineAgente.
	Origine string
	// SenzaAmbiti dice che il plugin non può ricevere gli ambiti
	// dell'esecuzione (pluginhost.Entry.SenzaAmbiti).
	SenzaAmbiti bool
	// Ora è il momento della decisione (policy.Richiesta.Quando), con cui
	// si valutano le finestre delle regole: chi chiama la prende dal suo
	// orologio, che i test sostituiscono. Zero vuol dire adesso.
	Ora time.Time
}

// Richiesta costruisce la richiesta della chiamata, senza bersagli (vedi
// Bersagli). Senza run nel contesto (POST /api/plugins/execute, i test)
// soggetto e team restano vuoti.
func Richiesta(ctx context.Context, c Chiamata) policy.Richiesta {
	r := policy.Richiesta{
		WorkflowID: c.WorkflowID,
		NodoID:     c.NodoID,
		PluginID:   c.PluginID,
		Effetti:    Effetti(c.Manifest),
		Segreti:    segreti.NomiNellaConfig(c.Config),
		Quando:     Ora(c.Ora),

		ReteFuoriDaNetguard: c.Manifest.RawNetwork,
		SenzaAmbiti:         c.SenzaAmbiti,
	}
	if run, ok := runctx.RunDi(ctx); ok {
		r.WorkflowID, r.WorkflowTeam = run.WorkflowID, run.Team
		r.Soggetto, r.Origine = run.Lancio.Soggetto, run.Lancio.Origine
		// L'ingaggio a cui il run è legato (0 = nessuno): lo stadio
		// dell'ingaggio di Decidi lo risolve in Ingaggio a monte (il flow lo
		// legge dallo store, services/engagementstore), qui si porta solo il
		// riferimento. Senza run (POST /api/plugins/execute, i test) resta 0.
		r.IngaggioID = run.IngaggioID
	}
	if c.Origine != "" {
		r.Origine = c.Origine
	}
	return r
}

// Ora è t in UTC, o l'ora attuale se t è zero: il momento della richiesta.
func Ora(t time.Time) time.Time {
	if t.IsZero() {
		t = time.Now()
	}
	return t.UTC()
}

// NetScope sono gli ambiti della decisione per l'esecuzione
// (plugincontract.Input.NetScope), nil se la decisione non ne porta.
func NetScope(d policy.Decisione) *plugincontract.NetScope {
	if d.Esito != policy.EsitoConsenti || d.Netguard == nil {
		return nil
	}
	return &plugincontract.NetScope{Mode: string(d.Netguard.Modalita), Targets: append([]string{}, d.Netguard.Voci...)}
}

// Effetti sono gli effetti del manifest come stringhe, con il default
// prudente di HasEffect per un plugin che non li dichiara (o che il registry
// non conosce più).
func Effetti(m plugincontract.Manifest) []string {
	var out []string
	for _, e := range plugincontract.EffettiNoti {
		if m.HasEffect(e) {
			out = append(out, string(e))
		}
	}
	return out
}
