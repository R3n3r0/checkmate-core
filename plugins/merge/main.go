// merge unisce fino a sei ingressi in un unico oggetto. Serve quando un nodo a
// valle ha bisogno di dati che arrivano da rami diversi del flow.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

// porte sono gli ingressi di merge, nell'ordine in cui compaiono nel nodo.
// Il motore tiene un solo valore per porta: per unire N rami servono N porte.
var porte = []string{"a", "b", "c", "d", "e", "f"}

// maxNome e' la lunghezza massima del nome di un campo in uscita.
const maxNome = 64

type config struct {
	// NomeA ... NomeF rinominano gli ingressi nell'oggetto risultante.
	NomeA string `json:"name_a"`
	NomeB string `json:"name_b"`
	NomeC string `json:"name_c"`
	NomeD string `json:"name_d"`
	NomeE string `json:"name_e"`
	NomeF string `json:"name_f"`
}

// nomi ritorna, per ogni porta, il nome del campo in uscita: quello scelto o,
// se vuoto, il nome della porta. Due porte con lo stesso nome sono un errore:
// una sovrascriverebbe l'altra senza avvisi.
func (c config) nomi() (map[string]string, error) {
	scelti := []string{c.NomeA, c.NomeB, c.NomeC, c.NomeD, c.NomeE, c.NomeF}
	out := map[string]string{}
	usati := map[string]string{}
	for i, p := range porte {
		n := strings.TrimSpace(scelti[i])
		if n == "" {
			n = p
		}
		if len(n) > maxNome || strings.ContainsAny(n, "\r\n\t\x00") {
			return nil, fmt.Errorf("name_%s non valido (al massimo %d caratteri, senza a capo)", p, maxNome)
		}
		if prima, ok := usati[n]; ok {
			return nil, fmt.Errorf("name_%s e name_%s hanno lo stesso nome %q: un ramo coprirebbe l'altro", prima, p, n)
		}
		usati[n] = p
		out[p] = n
	}
	return out, nil
}

type merge struct{}

func (merge) Manifest() plugincontract.Manifest {
	ingressi := make([]plugincontract.Port, len(porte))
	for i, p := range porte {
		ingressi[i] = plugincontract.Port{Name: p, Type: plugincontract.TypeAny, Description: fmt.Sprintf("Ingresso %d", i+1)}
	}
	return plugincontract.Manifest{
		Name:        "merge",
		Version:     "0.2.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Unisce i dati di più rami del workflow (fino a sei, ingressi a-f) in un unico oggetto con un campo per ramo, per i nodi che hanno bisogno di tutti: per esempio un messaggio che cita porte aperte, certificato e header. I rami non collegati o che non emettono non compaiono.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "name_a":{"type":"string","title":"Nome del primo ingresso","default":"a","maxLength":64},
    "name_b":{"type":"string","title":"Nome del secondo ingresso","default":"b","maxLength":64},
    "name_c":{"type":"string","title":"Nome del terzo ingresso","default":"c","maxLength":64},
    "name_d":{"type":"string","title":"Nome del quarto ingresso","default":"d","maxLength":64},
    "name_e":{"type":"string","title":"Nome del quinto ingresso","default":"e","maxLength":64},
    "name_f":{"type":"string","title":"Nome del sesto ingresso","default":"f","maxLength":64}
  }
}`),
		Inputs:  ingressi,
		Outputs: []plugincontract.Port{{Name: "out", Type: plugincontract.TypeAny, Description: "Oggetto con un campo per ramo"}},
		UI:      plugincontract.ResultUI{Type: "json"},
		Examples: []plugincontract.Example{
			{
				Title:       "Porte e certificato nello stesso messaggio",
				Description: "Il result di port-scan entra in a, quello di tls-check in b: ne esce {\"porte\": {...}, \"tls\": {...}} e template può scrivere \"{porte.host}: porte {porte.open_csv}\" insieme ai campi di tls.",
				Config:      json.RawMessage(`{"name_a":"porte","name_b":"tls"}`),
				Chain:       []string{"port-scan", "tls-check", "merge", "template", "notify"},
			},
			{
				Title:       "Due esiti in una sola chiamata a un webhook",
				Description: "I result di tls-check e http-headers dello stesso sito diventano un unico JSON {\"tls\": ..., \"header\": ...}, inviato da http con una sola richiesta.",
				Config:      json.RawMessage(`{"name_a":"tls","name_b":"header"}`),
				Chain:       []string{"tls-check", "http-headers", "merge", "http"},
			},
			{
				Title:       "Tre controlli dello stesso sito in un riepilogo",
				Description: "port-scan su a, tls-check su b, http-headers su c: un solo merge, senza metterne due in fila, dà {\"porte\": ..., \"tls\": ..., \"header\": ...} per un template unico.",
				Config:      json.RawMessage(`{"name_a":"porte","name_b":"tls","name_c":"header"}`),
				Chain:       []string{"port-scan", "tls-check", "http-headers", "merge", "template", "notify"},
			},
		},
		// none: unisce in memoria i dati dei rami in ingresso, senza rete.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

func (merge) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	nomi, err := cfg.nomi()
	if err != nil {
		return plugincontract.Output{}, err
	}

	// Le porte non collegate semplicemente non compaiono: merge resta utile
	// anche quando arriva un ramo solo.
	risultato := map[string]any{}
	for _, p := range porte {
		if v, ok := in.Data[p]; ok {
			risultato[nomi[p]] = v
		}
	}

	render, _ := json.Marshal(risultato)
	return plugincontract.Output{Data: map[string]any{"out": risultato}, Render: render}, nil
}

func main() { serve.Serve(merge{}) }
