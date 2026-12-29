// extract è un nodo di elaborazione: preleva un singolo campo dal dato che
// riceve e lo rilancia a valle. Serve quando il nodo a monte produce un oggetto
// ricco e quello a valle vuole solo una parte (es. l'host dentro un drift).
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
	// Path è il percorso a punti del campo da estrarre (es. "drift.host").
	Path string `json:"path"`
	// Obbligatorio: se il percorso non esiste, fallisce invece di non emettere
	// nulla. Utile quando a valle il dato serve davvero.
	Obbligatorio bool `json:"required"`
}

type extract struct{}

func (extract) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "extract",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Prende un solo campo da un dato più grande e lo passa avanti, per esempio l'host dentro il risultato di un confronto. Il campo si indica con un percorso a punti (host, data.hosts, services.0.port). Se manca, i nodi successivi non partono, oppure il nodo fallisce.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "path":{"type":"string","title":"Percorso","description":"Campi separati da punto; gli indici numerici entrano negli array (es. drift.unexpected_open.0)"},
    "required":{"type":"boolean","title":"Fallisci se assente","default":false}
  },
  "required":["path"]
}`),
		Inputs:  []plugincontract.Port{{Name: "in", Type: plugincontract.TypeAny, Description: "Dato da cui estrarre", Required: true}},
		Outputs: []plugincontract.Port{{Name: "out", Type: plugincontract.TypeAny, Description: "Campo estratto"}},
		UI:      plugincontract.ResultUI{Type: "json"},
		Examples: []plugincontract.Example{
			{
				Title:       "Approfondire solo l'host con porte inattese",
				Description: "baseline-diff emette drift solo quando le porte aperte non sono quelle attese, per esempio {\"host\": \"192.0.2.10\", \"unexpected_open\": [3389]}. extract ne prende host e nmap-scan lo analizza con il rilevamento delle versioni.",
				Config:      json.RawMessage(`{"path":"host","required":true}`),
				Chain:       []string{"port-scan", "baseline-diff", "extract", "nmap-scan"},
			},
			{
				Title:       "La lista di host dentro la risposta di un'API",
				Description: "La CMDB risponde {\"data\": {\"hosts\": [\"192.0.2.10\", \"192.0.2.11\"]}}: extract tiene solo la lista, che split percorre per far girare port-scan su ogni host.",
				Config:      json.RawMessage(`{"path":"data.hosts","required":true}`),
				Chain:       []string{"http", "extract", "split", "port-scan"},
			},
			{
				Title:       "Scansionare gli indirizzi dietro un nome",
				Description: "reach in modo dns risolve www.example.com e riporta gli indirizzi in resolved. extract prende quella lista; split e port-scan scansionano ogni indirizzo. Se il campo manca il ramo semplicemente non parte.",
				Config:      json.RawMessage(`{"path":"resolved"}`),
				Chain:       []string{"reach", "extract", "split", "port-scan"},
			},
		},
		// none: prende un campo dall'ingresso.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

func (extract) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.Path == "" {
		return plugincontract.Output{}, fmt.Errorf("percorso mancante")
	}

	valore, ok := xform.SoloValore(in.Data, "in")
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("nessun dato in ingresso")
	}

	estratto, trovato := xform.Lookup(valore, cfg.Path)
	if !trovato {
		if cfg.Obbligatorio {
			return plugincontract.Output{}, fmt.Errorf("percorso %q non presente nel dato in ingresso", cfg.Path)
		}
		// Non emettendo nulla, i nodi a valle restano inattivi: è
		// l'esecuzione condizionale del flow, non un errore.
		render, _ := json.Marshal(map[string]any{"trovato": false, "path": cfg.Path})
		return plugincontract.Output{Render: render}, nil
	}

	render, _ := json.Marshal(map[string]any{"trovato": true, "path": cfg.Path, "valore": estratto})
	return plugincontract.Output{Data: map[string]any{"out": estratto}, Render: render}, nil
}

func main() { serve.Serve(extract{}) }
