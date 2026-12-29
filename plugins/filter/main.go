// filter è un nodo di elaborazione che lascia passare il dato solo se una
// condizione regge. Quando non regge NON emette nulla: i nodi a valle restano
// inattivi, sfruttando l'esecuzione condizionale del flow. È così che si
// costruisce un ramo che scatta solo in certi casi.
package main

import (
	"context"
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/xform"
)

type config struct {
	Path  string `json:"path"`
	Op    string `json:"op"`
	Value string `json:"value"`
}

type filter struct{}

func (filter) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "filter",
		Version:     "0.2.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Lascia passare il dato solo se una condizione è vera: il campo esiste, non è vuoto, è uguale a un valore, lo contiene o supera una soglia (un numero come 0.5 o una gravità come high). Altrimenti i nodi a valle non partono: serve per i rami che scattano solo in certi casi.",
		// none: valuta una condizione sul dato in ingresso, senza rete.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "path":{"type":"string","title":"Percorso da esaminare","description":"Vuoto = tutto il dato in ingresso"},
    "op":{"type":"string","title":"Condizione","enum":["exists","not_empty","equals","contains","gt","gte","lt","lte"],"default":"not_empty","description":"gt >, gte >=, lt <, lte <= confrontano numeri, o gravità per rango (info < low < medium < high < critical)"},
    "value":{"type":"string","title":"Valore di confronto","description":"Per equals e contains un testo; per gt, gte, lt e lte un numero (es. 0.5) o una gravità (es. high)"}
  }
}`),
		Inputs:  []plugincontract.Port{{Name: "in", Type: plugincontract.TypeAny, Description: "Dato da filtrare", Required: true}},
		Outputs: []plugincontract.Port{{Name: "out", Type: plugincontract.TypeAny, Description: "Il dato, se la condizione regge"}},
		UI:      plugincontract.ResultUI{Type: "json"},
		Examples: []plugincontract.Example{
			{
				Title:       "Notificare solo se ci sono porte aperte",
				Description: "Collegato al result di port-scan: passa solo se la lista open non è vuota. Con zero porte aperte template e notify non partono e non arriva nessun messaggio.",
				Config:      json.RawMessage(`{"path":"open","op":"not_empty"}`),
				Chain:       []string{"port-scan", "filter", "template", "notify"},
			},
			{
				Title:       "Solo gli host di produzione di un CSV",
				Description: "csv manda una riga per giro, per esempio {\"host\": \"192.0.2.10\", \"ambiente\": \"prod\"}: filter lascia passare solo le righe con ambiente uguale a prod, le altre non vengono scansionate.",
				Config:      json.RawMessage(`{"path":"ambiente","op":"equals","value":"prod"}`),
				Chain:       []string{"csv", "filter", "nmap-scan", "collect", "markdown-report"},
			},
			{
				Title:       "Allarme se RDP è esposto",
				Description: "Passa solo se fra le porte aperte del result di port-scan c'è la 3389: un ramo dedicato con un messaggio diverso da quello ordinario.",
				Config:      json.RawMessage(`{"path":"open","op":"contains","value":"3389"}`),
				Chain:       []string{"port-scan", "filter", "template", "notify"},
			},
			{
				Title:       "Solo se il sito non risponde",
				Description: "Sul result di reach: passa quando reachable è false. Un'alternativa all'uscita down quando si vuole decidere su un campo preciso.",
				Config:      json.RawMessage(`{"path":"reachable","op":"equals","value":"false"}`),
				Chain:       []string{"reach", "filter", "notify"},
			},
			{
				Title:       "Allarme solo oltre dieci porte aperte",
				Description: "list-ops con count sulla lista open di port-scan dà un numero: filter con gt 10 lascia passare solo i conteggi oltre dieci, così il messaggio parte solo quando la superficie esposta è cresciuta davvero.",
				Config:      json.RawMessage(`{"op":"gt","value":"10"}`),
				Chain:       []string{"port-scan", "list-ops", "filter", "template", "notify"},
			},
		},
	}
}

func (filter) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}

	valore, ok := xform.SoloValore(in.Data, "in")
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("nessun dato in ingresso")
	}

	passa, err := xform.Condizione{Path: cfg.Path, Op: cfg.Op, Value: cfg.Value}.Valuta(valore)
	if err != nil {
		return plugincontract.Output{}, err
	}

	render, _ := json.Marshal(map[string]any{"passa": passa, "path": cfg.Path, "op": cfg.Op})
	if !passa {
		return plugincontract.Output{Render: render}, nil
	}
	return plugincontract.Output{Data: map[string]any{"out": valore}, Render: render}, nil
}

func main() { serve.Serve(filter{}) }
