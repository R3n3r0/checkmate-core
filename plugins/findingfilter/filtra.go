package main

import (
	"time"

	"go-va-continous-scanner/plugincontract"
)

// Esito è il risultato di Filtra.
type Esito struct {
	Tenuti    []plugincontract.Finding
	Soppressi []Soppresso
	Scadute   []Scaduta
}

// Soppresso è un finding tolto dalla lista, con la regola che l'ha tolto.
type Soppresso struct {
	Finding plugincontract.Finding
	Regola  Regola
}

// Scaduta è una regola scaduta, con i finding a cui si sarebbe applicata.
type Scaduta struct {
	Regola  Regola
	Avrebbe int
}

// Filtra applica le regole in ordine. Per ogni finding la prima regola di
// soppressione valida che corrisponde lo toglie; altrimenti la prima
// set_severity valida ne cambia la gravità e tutte le tag valide aggiungono le
// loro etichette. Le regole scadute non si applicano: si contano i finding a
// cui si sarebbero applicate.
func Filtra(regole []Regola, fs []plugincontract.Finding, oggi time.Time) Esito {
	var e Esito
	scadute := map[int]int{}
	attive := make([]Regola, 0, len(regole))
	for _, r := range regole {
		if r.scaduta(oggi) {
			scadute[r.indice] = 0
			continue
		}
		attive = append(attive, r)
	}
	for _, f := range fs {
		for _, r := range regole {
			if _, ok := scadute[r.indice]; ok && r.vale(f) {
				scadute[r.indice]++
			}
		}
		soppresso := false
		cambiata := false
		var tag []string
		var applicate []any
		for _, r := range attive {
			if !r.vale(f) {
				continue
			}
			switch r.Action {
			case azioneSopprimi:
				e.Soppressi = append(e.Soppressi, Soppresso{Finding: f, Regola: r})
				soppresso = true
			case azioneGravita:
				if cambiata {
					continue
				}
				cambiata = true
				if f.Severity != r.gravita {
					ev := copiaEvidenze(f.Evidence)
					ev["original_severity"] = string(f.Severity)
					f.Evidence = ev
					f.Severity = r.gravita
				}
				applicate = append(applicate, r.descrivi())
			case azioneTag:
				for _, t := range r.Tags {
					if !contiene(tag, t) {
						tag = append(tag, t)
					}
				}
				applicate = append(applicate, r.descrivi())
			}
			if soppresso {
				break
			}
		}
		if soppresso {
			continue
		}
		if len(applicate) > 0 {
			ev := copiaEvidenze(f.Evidence)
			if len(tag) > 0 {
				ev["tags"] = tag
			}
			ev["filter_rules"] = applicate
			f.Evidence = ev
		}
		e.Tenuti = append(e.Tenuti, f)
	}
	for _, r := range regole {
		if n, ok := scadute[r.indice]; ok {
			e.Scadute = append(e.Scadute, Scaduta{Regola: r, Avrebbe: n})
		}
	}
	return e
}

func copiaEvidenze(ev map[string]any) map[string]any {
	out := make(map[string]any, len(ev)+2)
	for k, v := range ev {
		out[k] = v
	}
	return out
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
