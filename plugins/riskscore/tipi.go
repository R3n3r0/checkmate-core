package main

import "go-va-continous-scanner/plugincontract"

// Fattori è la scomposizione del punteggio di un finding.
type Fattori struct {
	Peso          float64 `json:"severity_weight"`
	KEV           bool    `json:"kev"`
	Exploit       bool    `json:"exploit_public,omitempty"`
	EPSS          float64 `json:"epss,omitempty"`
	Sfruttabilita float64 `json:"exploitability"`
	Esposizione   float64 `json:"exposure"`
	MotivoEsp     string  `json:"exposure_reason,omitempty"`
	Criticita     float64 `json:"criticality"`
	RegolaCrit    string  `json:"criticality_rule,omitempty"`
}

// Voce è un finding con il suo punteggio.
type Voce struct {
	Finding     plugincontract.Finding
	Host        string
	Punteggio   float64
	Fattori     Fattori
	Spiegazione string
}

// Asset è il riepilogo di un host.
type Asset struct {
	Host      string
	Punteggio float64
	Gravita   plugincontract.Severity
	Voci      []Voce // in ordine di punteggio
	Criticita float64
	Regola    string
}
