package agent

// Compito è un task del piano: dati, non un'azione eseguita. L'engine (parte 2)
// lo esegue ri-validando perimetro e policy al lancio.
type Compito struct {
	N int `json:"n"`
	// Tipo è TaskRecon o TaskOffensivo: lo decide il catalogo, non il modello.
	Tipo string `json:"tipo"`
	// Strumento è il plugin del task.
	Strumento string `json:"strumento"`
	// Nodo è il nodo del flow che lo esegue: agent@builtin per la ricognizione
	// (worker ReAct), lo stesso plugin per un'azione offensiva (nodo gated).
	Nodo string `json:"nodo"`
	// Obiettivo è ciò che il task deve fare, come l'ha scritto il modello:
	// DATO NON FIDATO, troncato, mai eseguito come istruzione.
	Obiettivo string `json:"obiettivo"`
	// Bersaglio è la destinazione del task (host/IP/rete), validata contro il
	// perimetro dell'ingaggio; vuota se il modello non ne ha indicata una
	// ammessa.
	Bersaglio string `json:"bersaglio,omitempty"`
	// DaGated è vero per ogni azione offensiva: diventa un nodo gated da
	// approvazione, mai una tool-call (§5.2).
	DaGated bool `json:"da_gated"`
	// Policy è l'anteprima di cosa deciderebbe la policy sul task (origine
	// planner), per la console: non sostituisce la ri-validazione al lancio,
	// dove le finestre si valutano all'ora di esecuzione (§5.4).
	Policy *DecisionePolicy `json:"policy,omitempty"`
}

// RicordoPiano è un ricordo della conoscenza entrato nel piano, per la console:
// identità e punteggio, non il testo grezzo (che è un dato non fidato dato solo
// al modello, fra delimitatori).
type RicordoPiano struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`
	Punteggio float32 `json:"punteggio"`
}

// Piano è l'uscita del planner: la decomposizione dell'ingaggio in task. È dati
// serializzabili, non azioni.
type Piano struct {
	IngaggioID       uint           `json:"ingaggio_id"`
	IngaggioVersione uint           `json:"ingaggio_versione"`
	Objective        string         `json:"objective"`
	Perimetro        []string       `json:"perimetro"`
	Endpoint         string         `json:"endpoint,omitempty"`
	Model            string         `json:"model"`
	Compiti          []Compito      `json:"compiti"`
	Recon            int            `json:"recon"`
	Offensivi        int            `json:"offensivi"`
	Memoria          []RicordoPiano `json:"memoria,omitempty"`
	GenerateCalls    int            `json:"generate_calls"`
	Troncato         bool           `json:"troncato,omitempty"`
	Avvisi           []string       `json:"avvisi,omitempty"`
}

// statoPlanner tiene il contatore delle chiamate al modello (per il budget) e
// gli avvisi.
type statoPlanner struct {
	generate int
	avvisi   []string
}
