package main

import (
	"go-va-continous-scanner/plugincontract"
)

// Controllo e' una voce della lista fissa.
type Controllo struct {
	// Percorso e' relativo alla base (o all'origine se Radice) ed e' la Key
	// del finding.
	Percorso string
	// Head: si usa HEAD invece di GET, per non scaricare la risorsa.
	Head bool
	// Radice: il file ha senso solo alla radice dell'origine.
	Radice    bool
	Gravita   plugincontract.Severity
	Titolo    string
	Dettaglio string
	// Riferimenti va nel finding.
	Riferimenti []string
	// Riconosci dice se la risposta e' davvero la risorsa e ne ritorna
	// l'evidenza, senza segreti.
	Riconosci func(r *Risposta) (bool, map[string]any)
	// GravitaDa, se c'e', sceglie la gravita' in base all'evidenza.
	GravitaDa func(ev map[string]any) plugincontract.Severity
	// Informa sostituisce Riconosci per i controlli informativi
	// (security.txt, robots.txt): ritorna il finding da emettere, o nil.
	Informa func(r *Risposta) *nota
}

type nota struct {
	Gravita   plugincontract.Severity
	Titolo    string
	Dettaglio string
	Evidenza  map[string]any
}

const (
	maxChiavi       = 50
	maxLunghezzaVoc = 200
)
