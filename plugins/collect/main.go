// collect chiude un ciclo: raccoglie in una lista sola i valori arrivati a ogni
// giro e prosegue una volta sola. E' cio' che permette di esprimere "scansiona
// cinquanta host, POI mandami un report unico".
//
// Il nodo dichiara Collects nel manifest: e' l'engine a trattarlo come confine
// del ciclo, eseguendolo alla fine invece che a ogni elemento.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/xform"
)

type config struct {
	// Path, se indicato, estrae un campo da ogni elemento raccolto invece di
	// tenerlo intero: utile per ridurre subito a una lista di valori semplici.
	Path string `json:"path"`
	// ScartaVuoti toglie dalla lista gli elementi nulli o vuoti.
	ScartaVuoti bool `json:"skip_empty"`
}

type collect struct{}

func (collect) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "collect",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Chiude un ciclo aperto da split, csv o subdomain-enum: aspetta la fine di tutti i giri e passa avanti una lista sola con i risultati. Serve per avere un report o una notifica unici invece di uno per host. Può tenere un solo campo e scartare i vuoti.",
		Collects:    true,
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "path":{"type":"string","title":"Campo da raccogliere","description":"Vuoto = tiene l'elemento intero"},
    "skip_empty":{"type":"boolean","title":"Scarta i valori vuoti","default":false}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "in", Type: plugincontract.TypeAny, Description: "Un valore per giro del ciclo", Required: true},
		},
		Outputs: []plugincontract.Port{
			{Name: "out", Type: plugincontract.TypeAny, Description: "La lista di tutti i valori raccolti"},
			{Name: "count", Type: "number", Description: "Quanti valori sono stati raccolti"},
		},
		UI: plugincontract.ResultUI{Type: "json"},
		Examples: []plugincontract.Example{
			{
				Title:       "Un report unico per tutti gli host",
				Description: "csv fa girare port-scan una volta per riga; collect, collegato all'uscita findings, aspetta l'ultimo giro e passa a markdown-report tutte le liste insieme: un solo report e una sola notifica.",
				Config:      json.RawMessage(`{"skip_empty":true}`),
				Chain:       []string{"csv", "port-scan", "collect", "markdown-report", "notify"},
			},
			{
				Title:       "Elenco dei siti non raggiungibili",
				Description: "reach emette sull'uscita down solo per i siti che non rispondono. collect ne tiene il campo target e scarta i giri senza valore: arriva a notify una lista come [\"shop.example.com\"].",
				Config:      json.RawMessage(`{"path":"target","skip_empty":true}`),
				Chain:       []string{"csv", "reach", "collect", "notify"},
			},
			{
				Title:       "Tutti i sottodomini in un'unica valutazione",
				Description: "subdomain-enum fa girare tls-check una volta per sottodominio; collect riunisce i finding così che risk-score li valuti insieme e jira-ticket li tratti in un solo run.",
				Config:      json.RawMessage(`{}`),
				Chain:       []string{"subdomain-enum", "tls-check", "collect", "risk-score", "jira-ticket"},
			},
		},
		// none: raccoglie i risultati dei giri del ciclo, senza rete.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

func (collect) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	// L'host consegna qui la lista dei valori arrivati a ogni giro.
	grezzo, ok := xform.SoloValore(in.Data, "in")
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("nessun dato raccolto: collega questo nodo a valle di un nodo che itera")
	}

	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}

	lista, ok := grezzo.([]any)
	if !ok {
		// Fuori da un ciclo il nodo riceve un valore solo: lo si tratta come
		// lista di uno, cosi' il flow resta valido anche senza iterazione.
		lista = []any{grezzo}
	}

	raccolti := make([]any, 0, len(lista))
	for _, el := range lista {
		v := el
		if cfg.Path != "" {
			estratto, trovato := xform.Lookup(el, cfg.Path)
			if !trovato {
				if cfg.ScartaVuoti {
					continue
				}
				v = nil
			} else {
				v = estratto
			}
		}
		if cfg.ScartaVuoti && vuoto(v) {
			continue
		}
		raccolti = append(raccolti, v)
	}

	render, _ := json.Marshal(map[string]any{"raccolti": len(raccolti), "valori": raccolti})
	return plugincontract.Output{
		Data:   map[string]any{"out": raccolti, "count": len(raccolti)},
		Render: render,
	}, nil
}

func main() { serve.Serve(collect{}) }

// vuoto dice se un valore raccolto non porta nulla: nullo, testo vuoto, lista
// o oggetto senza elementi. Un port-scan senza porte aperte dà [] e con
// skip_empty non deve finire nella lista.
func vuoto(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Slice, reflect.Map, reflect.Array:
		return rv.Len() == 0
	}
	return xform.ToString(v) == ""
}
