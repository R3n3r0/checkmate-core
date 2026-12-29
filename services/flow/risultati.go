package flow

import (
	"context"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"time"
)

// NodeResult è l'esito dell'esecuzione di un singolo nodo.
type NodeResult struct {
	NodeID uint
	Status model.RunStatus
	Output plugincontract.Output
	Err    error
	// Iterazione identifica il giro del ciclo in cui il nodo è stato eseguito,
	// quando si trova a valle di un nodo che itera. Vuoto per un'esecuzione
	// normale, "3" al terzo elemento, "1.2" con cicli annidati.
	Iterazione string
	// Riusato: il nodo non è stato eseguito, il suo esito viene dal run
	// ripreso (vedi Opzioni.Precedenti).
	Riusato bool
	// CicloCompleto vale per un nodo che ha chiesto di iterare: il suo ciclo
	// è arrivato in fondo, tutti i giri e i collettori senza errori. È ciò che
	// permette a una ripresa di riusare il ciclo intero invece di rifarlo.
	CicloCompleto bool
	// Durata è il tempo impiegato dal plugin; zero per un nodo saltato o riusato.
	Durata time.Duration
	// Policy è la decisione della policy sul nodo (dto.PolicyDecision in
	// JSON). L'engine non la guarda: la riempie il service da ciò che il
	// gancio PrimaDelNodo ha deciso, e torna da un NodeRun salvato perché
	// un run che prosegue dopo una pausa la conservi.
	Policy string
}

// Result è l'esito complessivo di un run.
type Result struct {
	Status  model.RunStatus
	Err     error
	Results []NodeResult // in ordine topologico, con i giri dei cicli in ordine di elemento
}

// Opzioni regola un run oltre al grafo.
type Opzioni struct {
	// Precedenti sono i risultati del run da riprendere, nell'ordine in cui
	// sono stati salvati. Un nodo fuori dai cicli riuscito in quel run, con
	// tutti i nodi a monte a loro volta stabili, non viene rieseguito: il suo
	// output viene riusato. Un ciclo si riusa solo intero, se era completo
	// (vedi NodeResult.CicloCompleto). nil = run normale.
	Precedenti []NodeResult
	// Notifica, se impostata, riceve ogni esito appena il nodo finisce, nell'
	// ordine in cui i nodi finiscono davvero (non quello di Result.Results).
	// Non viene mai chiamata da due goroutine insieme. Il service la usa per
	// salvare l'avanzamento: un run interrotto da un riavvio resta
	// riprendibile.
	Notifica func(NodeResult)
	// Barriera dice quali nodi girano per ultimi: un nodo barriera parte solo
	// quando, oltre ai suoi nodi a monte, il resto del run è fermo (nessun
	// nodo in corso, nessun altro pronto a partire). Oggi è
	// finding-events@builtin, che deve trovare nello storico i finding del
	// run già registrati. Va fuori dai cicli: dentro un giro fallisce. nil =
	// nessuna barriera.
	Barriera func(model.Node) bool
	// PrimaFase, se impostata, viene chiamata una volta sola, appena prima
	// che giri il primo nodo barriera, con gli esiti raccolti fin lì (in
	// ordine, come Result.Results) e se sono tutti senza errori. Il service
	// vi registra i finding del run fin lì (findings.RecordRunPartial).
	PrimaFase func(ctx context.Context, risultati []NodeResult, senzaErrori bool)
	// PrimaDelNodo, se impostata, completa l'ingresso di un nodo appena prima
	// che il plugin giri: il service vi aggiunge lo stato persistente del
	// nodo e i metadati degli asset (Input.State, Input.AssetMeta).
	// iterazione è quella del giro, vuota fuori dai cicli. Un errore fa
	// fallire il nodo senza eseguirlo. Può essere chiamata da più goroutine
	// insieme.
	PrimaDelNodo func(ctx context.Context, node model.Node, iterazione string, in *plugincontract.Input) error
	// DopoIlNodo, se impostata, riceve l'uscita di un nodo appena eseguito
	// e riuscito, prima che vada ai nodi a valle e nell'esito: il service vi
	// salva Output.State e lo toglie dall'uscita. Un errore fa fallire il
	// nodo. Mai chiamata per un nodo riusato da una ripresa. Può essere
	// chiamata da più goroutine insieme.
	DopoIlNodo func(ctx context.Context, node model.Node, iterazione string, out *plugincontract.Output) error
}

// contesto raccoglie ciò che resta invariato lungo tutta l'esecuzione.
type contesto struct {
	incoming  map[uint][]model.Edge
	adiacenti map[uint][]uint
	// aggrega dice se il nodo indicato chiude un ciclo invece di girarci dentro.
	aggrega func(node model.Node) bool
	// plugin è il plugin di ogni nodo: serve a riconoscere gli edge che
	// escono da approval-gate (vedi ambito.ingressi).
	plugin map[uint]string
}
