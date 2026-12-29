// listops applica le operazioni comuni su una lista: rimuovere i duplicati,
// ordinare, invertire, tagliare, contare. Sono i passaggi che altrimenti ogni
// autore di plugin dovrebbe reimplementare.
package main

import (
	"go-va-continous-scanner/plugincontract/serve"
)

type config struct {
	// Op: where | select | dedup | sort | reverse | slice | count
	Op string `json:"op"`
	// Path individua la lista dentro il dato. Vuoto = il dato stesso.
	Path string `json:"path"`
	// Chiave, per dedup e sort su liste di oggetti.
	Chiave string `json:"key"`
	// Da e A per slice.
	Da int `json:"from"`
	A  int `json:"to"`
	// Discendente per sort.
	Discendente bool `json:"desc"`

	// Confronto e Valore servono a "where": tengono solo gli elementi per cui
	// Chiave soddisfa la condizione.
	Confronto string `json:"cmp"`
	Valore    string `json:"value"`

	// Campi serve a "select": la proiezione. Nome in uscita -> percorso dentro
	// l'elemento. Con una sola voce si ottiene una lista di valori semplici,
	// con piu' voci una lista di oggetti ridotti.
	Campi map[string]string `json:"fields"`
}

type listops struct{}

func main() { serve.Serve(listops{}) }
