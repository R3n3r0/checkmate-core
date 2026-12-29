// Package conoscenza è il layer di conoscenza estendibile di checkmate
// (docs/DESIGN-AUDIT-PRODOTTO.md §9): ogni risultato — un finding, un asset,
// una relazione, l'osservazione di un agente, il contenuto di una pagina,
// l'output di un tool — è interrogabile come GRAFO (KG) e in forma
// VETTORIALE/semantica. Il principio è estendere l'infrastruttura esistente
// dietro un'interfaccia, non reinventarla: il grafo è soddisfatto
// dall'adattatore su services/relazioni (+ exposuregraph, già attivi); il
// vettoriale da un adapter locale senza dipendenze esterne.
//
// Invarianti (§9.5):
//   - due dimensioni dietro interfacce (Grafo, IndiceVettoriale), con adapter
//     scelti da config/flag tramite un registry: un nuovo backend è un nuovo
//     adapter, zero modifiche ai chiamanti;
//   - il grafo resta ON come oggi; il vettoriale è OFF finché non è configurato
//     un endpoint di embeddings — a vettoriale spento il comportamento è
//     IDENTICO a oggi (IndiceVettoriale è un no-op);
//   - FAIL-OPEN sul semantico: se l'indice non è disponibile, l'audit procede e
//     la ricerca degrada (è un plus, non un gate) — l'opposto
//     dell'enforcement del perimetro, che è fail-closed;
//   - conoscenza PARTIZIONATA per team + ingaggio: stesso modello d'accesso di
//     relazioni.LeggiPer, così la ricerca non travalica il perimetro.
package conoscenza

import (
	"context"

	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/accesso"
)

// Perimetro è il perimetro d'accesso di una richiesta: lo stesso tipo che usa
// services/relazioni.LeggiPer, così la conoscenza a grafo rispetta i team senza
// un modello d'accesso proprio.
type Perimetro = accesso.Accesso

// RelazioniDiIngresso sono le relazioni emesse da un run, come le riceve il
// punto d'ingest unificato (§9.3). Per l'adattatore di default sono già
// materializzate da services/flow → services/relazioni; il tipo esiste perché
// un backend a grafo esterno possa riceverle.
type RelazioniDiIngresso struct {
	RunID      uint
	WorkflowID uint
	Ambito     string
	Relazioni  []findingkit.Relazione
}

// Documento è un'unità di conoscenza da indicizzare nella dimensione
// vettoriale. Porta sempre la sua partizione: Team e IngaggioID. L'ID è
// l'identificativo logico del documento dentro la partizione (reindicizzarlo
// ne sostituisce il contenuto).
type Documento struct {
	// ID è l'identificativo logico nel partizionamento (team, ingaggioID):
	// l'impronta di un finding/asset/relazione o un id scelto dal produttore.
	ID string
	// Testo è il contenuto da indicizzare. Viene sanitizzato e troncato in
	// Indicizza: nessun valore di segreto vi finisce.
	Testo string
	// Kind è la natura del documento (finding, asset, relation, osservazione,
	// pagina, tool-output…): un filtro, non interpretato.
	Kind string
	// Metadati sono coppie chiave→valore trasportate col documento (facoltative).
	// Non entrano nella similarità; servono ai consumatori.
	Metadati map[string]string
	// Team e IngaggioID sono la partizione. IngaggioID 0 = conoscenza comune del
	// team (nessun ingaggio).
	Team       string
	IngaggioID uint
}

// Risultato è un documento trovato dalla ricerca semantica, con il suo
// punteggio di similarità (coseno, in [-1,1]; più alto = più pertinente).
type Risultato struct {
	ID         string
	Testo      string
	Kind       string
	Team       string
	IngaggioID uint
	// Punteggio è la similarità coseno fra il testo cercato e il documento.
	Punteggio float32
}

// Filtri restringono la ricerca vettoriale. Team e IngaggioID non sono
// facoltativi: Cerca li applica SEMPRE (partizionamento per perimetro). Kind,
// se non vuoto, restringe a un tipo di documento.
type Filtri struct {
	Team       string
	IngaggioID uint
	Kind       string
}

// IndiceVettoriale è la dimensione semantica della conoscenza. A vettoriale
// spento (nessun endpoint di embeddings) l'implementazione è un no-op:
// Indicizza e Cerca non fanno nulla e non propagano errori (fail-open).
type IndiceVettoriale interface {
	// Indicizza scrive o sostituisce i documenti nell'indice. Il testo è
	// sanitizzato e troncato. A indice spento è un no-op silenzioso.
	Indicizza(ctx context.Context, doc ...Documento) error
	// Cerca torna i k documenti più simili a testo dentro la partizione dei
	// filtri (team + ingaggioID applicati sempre), dal più pertinente. A indice
	// spento torna nil, nil. Il chiamante DEVE aver già validato il perimetro
	// (accesso.Vede) sul team dei filtri: Cerca impone la partizione ma non
	// verifica l'abilitazione del chiamante al team indicato.
	Cerca(ctx context.Context, testo string, filtri Filtri, k int) ([]Risultato, error)
	// Attivo dice se l'indice è configurato e operativo.
	Attivo() bool
}

// Vicino è un'entità adiacente nel grafo, raggiunta da un arco.
type Vicino struct {
	// Entita è l'impronta dell'entità adiacente (findingkit.ImprontaEntita).
	Entita string
	Label  string
	Kind   string
	// Tipo è il tipo della relazione che collega (kebab-case).
	Tipo string
}

// Percorso è una sequenza di impronte da un'entità a un'altra lungo gli archi
// del grafo.
type Percorso struct {
	Nodi []string
}

// Grafo è la dimensione a grafo (KG) della conoscenza. L'adattatore di default
// è soddisfatto da services/relazioni (lettura) ed è già alimentato da
// services/flow a fine run; un adattatore futuro verso un graph-DB (Neo4j…)
// sta dietro la stessa interfaccia, senza toccare i chiamanti.
type Grafo interface {
	// Ingerisci è il punto d'ingest unificato verso il backend a grafo. Per
	// l'adattatore di default è un no-op documentato: le relazioni sono già
	// materializzate da services/flow → services/relazioni.Store.Registra; il
	// metodo esiste perché un backend esterno possa ricevere le scritture.
	Ingerisci(ctx context.Context, rel RelazioniDiIngresso) error
	// Vicini torna le entità adiacenti all'entità data (impronta), filtrando
	// per tipo di relazione se tipo non è vuoto, entro il perimetro di acc.
	Vicini(ctx context.Context, acc Perimetro, entita, tipo string) ([]Vicino, error)
	// Percorsi torna i percorsi da→a trovati nel grafo entro maxProfondita
	// archi, entro il perimetro di acc.
	Percorsi(ctx context.Context, acc Perimetro, da, a string, maxProfondita int) ([]Percorso, error)
}
