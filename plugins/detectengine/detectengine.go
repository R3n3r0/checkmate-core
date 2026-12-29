// Package detectengine e' il motore di detection nativo di checkmate: regole
// DICHIARATIVE (dati, non codice) che girano su una risposta HTTP e producono
// esiti. E' il cuore che sostituisce il matching di nuclei per la coda corta,
// scritto in Go e senza fetch a runtime: il ruleset e' nel binario.
//
// Non e' un plugin: e' una libreria che il plugin `detect` importa. Il matching
// di basso livello si appoggia a plugins/webmatch (pre-filtro a parole,
// estrazione versione). La gravita' usa i tipi di plugincontract, cosi' gli
// esiti diventano finding senza conversioni.
package detectengine

import (
	"net/http"
	"regexp"

	"go-va-continous-scanner/plugincontract"
)

// Regola e' una regola di detection dichiarativa. Serializzabile in JSON e
// incorporabile: l'ID e' stabile (diventa la Key del finding), cosi' un run
// riconosce lo stesso esito del run prima.
type Regola struct {
	ID          string                  `json:"id"`
	Kind        string                  `json:"kind"`
	Titolo      string                  `json:"titolo"`
	Dettaglio   string                  `json:"dettaglio,omitempty"`
	Gravita     plugincontract.Severity `json:"gravita"`
	Riferimenti []string                `json:"riferimenti,omitempty"`
	// Stato elenca gli status ammessi; vuoto = qualunque.
	Stato []int `json:"stato,omitempty"`
	// Parole e' un pre-filtro di velocita' sul corpo: se non vuoto, almeno una
	// deve comparire (minuscola) perche' la regola giri. Non e' precisione.
	Parole []string `json:"parole,omitempty"`
	// Match sono le condizioni: TUTTE devono valere (AND).
	Match []Match `json:"match"`
}

// Match e' una condizione su una parte della risposta.
type Match struct {
	// Dove: "corpo" oppure "header".
	Dove string `json:"dove"`
	// Header e' il nome dell'header quando Dove == "header".
	Header string `json:"header,omitempty"`
	// Regex e' il pattern; se vuoto si usano Parole (sottostringhe).
	Regex string `json:"regex,omitempty"`
	// Parole: sottostringhe cercate quando Regex e' vuoto.
	Parole []string `json:"parole,omitempty"`
	// Tutte: se true i valori vanno in AND (tutti), altrimenti OR (almeno uno).
	Tutte bool `json:"tutte,omitempty"`
	// Nega: la condizione vale quando NON combacia.
	Nega bool `json:"nega,omitempty"`
	// Versione: con Regex, estrae una versione dai gruppi di cattura.
	Versione bool `json:"versione,omitempty"`
}

// Risposta e' l'input del motore: cio' che di una risposta HTTP serve al
// matching. La riempira' la porta "response" ricca di web-crawl.
type Risposta struct {
	Stato  int
	Header http.Header
	Corpo  []byte
}

// Esito e' una regola che ha combaciato su una risposta.
type Esito struct {
	RegolaID string
	Versione string
	Prove    map[string]any
}

// regolaCompilata e' una Regola con le espressioni gia' compilate.
type regolaCompilata struct {
	Regola
	match []matchCompilato
}

type matchCompilato struct {
	Match
	re *regexp.Regexp
}
