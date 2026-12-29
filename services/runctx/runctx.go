// Package runctx porta nel contesto di un nodo ciò che l'host sa del run in
// corso: quale run, quale nodo, in quale giro di ciclo, e quali segreti non
// devono finire negli output salvati. Lo scrivono il servizio dei workflow e
// l'engine (services/flow), lo leggono i nodi built-in che ne hanno bisogno
// (oggi approval-gate@builtin, services/approvals).
//
// Sta in un package a sé perché flow importa i nodi built-in: se il contesto
// stesse in flow, un nodo che lo legge creerebbe un ciclo di import.
package runctx

import (
	"context"

	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/identita"
	"go-va-continous-scanner/services/policy"
)

// Run descrive il run in esecuzione.
type Run struct {
	ID         uint
	WorkflowID uint
	// Team è il team del workflow ("" = comune): i nodi che leggono o
	// scrivono dati di altri workflow (finding, asset, relazioni) restano
	// nel suo perimetro (Perimetro).
	Team string
	// Catena sono il run stesso e quelli che riprende, dal più recente:
	// [ID, ResumedFrom, ResumedFrom del ResumedFrom...]. Un nodo che apre
	// qualcosa di persistente (una richiesta di approvazione) lo ritrova
	// lungo la catena dopo una ripresa.
	Catena []uint
	// Segreti raccoglie i valori da mascherare negli output salvati. Mai nil
	// in un Run costruito con Nuovo.
	Segreti *Segreti
	// Lancio è chi ha lanciato il run e come, per le decisioni della
	// policy (services/policy). Il servizio dei workflow lo salva nel run
	// (WorkflowRun.Lancio) e lo ritrova quando il run prosegue dopo
	// un'approvazione; vuoto se chi lancia il run non lo dice (vedi
	// LancioDi).
	Lancio Lancio
	// IngaggioID è l'ingaggio/perimetro (model.Engagement) a cui il run è
	// legato, 0 se nessuno (docs/DESIGN-AUDIT-PRODOTTO.md §1.6): i nodi vi
	// leggono il riferimento per la policy.Richiesta, e lo stadio
	// dell'ingaggio di policy.Decidi vi impone il perimetro. Si ricava dal
	// lancio (Lancio.IngaggioID), così sopravvive alle riprese. 0 =
	// comportamento storico, identico a prima dell'ingaggio.
	IngaggioID uint
	// IngaggioVersione è la revisione dell'ingaggio al lancio: entra
	// nell'improntaPolicy dell'approvazione del nodo (§2.4) insieme
	// all'IngaggioID.
	IngaggioVersione uint
}

// Lancio è chi ha lanciato un run e da dove: il Soggetto e l'Origine di
// una policy.Richiesta.
type Lancio struct {
	Soggetto policy.Soggetto
	// Origine è uno dei policy.Origine*, o "" se non si sa.
	Origine string
	// Richiedenti sono le persone o i token che rispondono del lancio: chi
	// lancia dalla console o con un token (e chi ha creato il token API), o
	// chi ha creato il trigger (identita.Ignoto per un trigger creato prima
	// che lo si salvasse); in una ripresa anche i richiedenti del run
	// ripreso, e così di tutta la catena.
	// Non decidono le richieste che la policy apre per i nodi del run
	// (services/approvals). Vuoto per un lancio senza credenziali; in un
	// lancio salvato prima del campo si ricava dal Soggetto
	// (identita.DiSoggetto).
	Richiedenti []identita.Identita
	// IngaggioID è l'ingaggio/perimetro a cui il run è legato, 0 se nessuno
	// (docs/DESIGN-AUDIT-PRODOTTO.md §1.6). Si salva in WorkflowRun.Lancio e
	// si rigioca alle riprese, così un run ripreso resta legato allo stesso
	// ingaggio. Opzionale: un lancio senza (o salvato prima del campo) è il
	// comportamento storico, identico a prima.
	IngaggioID uint
	// IngaggioVersione è la revisione dell'ingaggio al lancio, per
	// l'improntaPolicy dell'approvazione del nodo (§2.4).
	IngaggioVersione uint
}

type chiaveLancio struct{}

// ConLancio segna ctx con chi lancia il run che vi verrà eseguito: lo
// fanno i controller (dal Principal della richiesta) e lo scheduler (dal
// trigger).
func ConLancio(ctx context.Context, l Lancio) context.Context {
	return context.WithValue(ctx, chiaveLancio{}, l)
}

// LancioDi ritorna il lancio segnato in ctx; false se nessuno l'ha segnato.
func LancioDi(ctx context.Context) (Lancio, bool) {
	l, ok := ctx.Value(chiaveLancio{}).(Lancio)
	return l, ok
}

// Nuovo prepara il Run con i segreti vuoti.
func Nuovo(id, workflowID uint, catena []uint) Run {
	if len(catena) == 0 {
		catena = []uint{id}
	}
	return Run{ID: id, WorkflowID: workflowID, Catena: catena, Segreti: &Segreti{}}
}

// Perimetro è ciò che un run può leggere e scrivere fuori dal suo workflow:
// un workflow di un team vede i dati dei workflow del team e di quelli
// comuni, e gestisce gli asset del team; uno comune (lo gestisce solo chi
// vede tutto) vede tutto.
func (r Run) Perimetro() accesso.Accesso {
	if r.Team == "" {
		return accesso.Pieno
	}
	return accesso.PerTeam([]string{r.Team})
}

// PerimetroDi è il perimetro del run del contesto; fuori da un run (POST
// /api/plugins/execute, che chi lavora per team non può usare, e i test)
// tutto.
func PerimetroDi(ctx context.Context) accesso.Accesso {
	if r, ok := RunDi(ctx); ok {
		return r.Perimetro()
	}
	return accesso.Pieno
}

type chiaveRun struct{}

// ConRun mette il run nel contesto con cui l'engine esegue i nodi.
func ConRun(ctx context.Context, r Run) context.Context {
	return context.WithValue(ctx, chiaveRun{}, r)
}

// RunDi ritorna il run del contesto; false se il nodo gira fuori da un run
// (POST /api/plugins/execute, test).
func RunDi(ctx context.Context) (Run, bool) {
	r, ok := ctx.Value(chiaveRun{}).(Run)
	return r, ok && r.ID != 0
}
