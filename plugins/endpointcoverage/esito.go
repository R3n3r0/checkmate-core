package main

import (
	"go-va-continous-scanner/plugincontract"
)

// Esito e' il risultato del confronto.
type Esito struct {
	Righe    []map[string]any
	Scoperti []any
	Coperti  []any
	Incerti  []any
	Findings []plugincontract.Finding
	Conteggi map[string]int
	Orfani   map[string]int
	Avvisi   []string
}

// stati di salute di Defender che vogliono dire "il sensore non riferisce".
var saluteCompromessa = map[string]bool{"NoSensorData": true, "ImpairedCommunication": true, "NoSensorDataImpairedCommunication": true}

func (es *Esito) risultato(elenchi []Elenco, host int, completo bool) map[string]any {
	fonti := []map[string]any{}
	for _, e := range elenchi {
		m := map[string]any{"provider": e.Fonte, "devices": len(e.Dispositivi), "pages": e.Pagine, "unmatched_devices": es.Orfani[e.Fonte], "complete": e.Errore == ""}
		if e.Errore != "" {
			m["error"] = e.Errore
		}
		fonti = append(fonti, m)
	}
	out := map[string]any{"hosts": host, "uncovered": len(es.Scoperti), "covered": len(es.Coperti), "uncertain": len(es.Incerti),
		"counts": es.Conteggi, "providers": fonti, "complete": completo}
	if len(es.Avvisi) > 0 {
		out["warnings"] = es.Avvisi
	}
	return out
}
