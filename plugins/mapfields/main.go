// mapfields ricompone il dato in ingresso in un oggetto nuovo, scegliendo quali
// campi tenere e come chiamarli. È l'adattatore da usare quando il nodo a valle
// vuole una forma diversa da quella prodotta a monte.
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
	// Fields associa il nome del campo in uscita al percorso da cui prenderlo.
	Fields map[string]string `json:"fields"`
	// Strict fallisce se un percorso non esiste, invece di ometterne il campo.
	Strict bool `json:"strict"`
}

type mapFields struct{}

func (mapFields) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "map-fields",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Costruisce un oggetto nuovo con i soli campi che servono, presi dal dato in ingresso e chiamati come li vuole il nodo successivo, per esempio host da drift.host. È l'adattatore fra due nodi che usano nomi o forme diverse, o per preparare il corpo di un webhook.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "fields":{"type":"object","title":"Campi","description":"nome in uscita -> percorso in ingresso, es. {\"host\":\"drift.host\"}"},
    "strict":{"type":"boolean","title":"Fallisci sui campi assenti","default":false}
  },
  "required":["fields"]
}`),
		Inputs:  []plugincontract.Port{{Name: "in", Type: plugincontract.TypeAny, Description: "Dato da ricomporre", Required: true}},
		Outputs: []plugincontract.Port{{Name: "out", Type: plugincontract.TypeAny, Description: "Oggetto ricomposto"}},
		UI:      plugincontract.ResultUI{Type: "json"},
		Examples: []plugincontract.Example{
			{
				Title:       "Corpo compatto per un webhook",
				Description: "Dal result di port-scan tiene solo host, porte aperte e durata, con i nomi che si aspetta il sistema esterno; http lo invia come JSON.",
				Config:      json.RawMessage(`{"fields":{"asset":"host","porte_aperte":"open","durata_ms":"duration_ms"}}`),
				Chain:       []string{"port-scan", "map-fields", "http"},
			},
			{
				Title:       "Rinominare le colonne di un inventario",
				Description: "Un CSV esportato con le colonne \"Indirizzo IP\" e \"Responsabile\": map-fields le riporta a host e owner, il nome che usano i nodi a valle. Con strict una riga senza indirizzo fa fallire il nodo invece di passare vuota.",
				Config:      json.RawMessage(`{"fields":{"host":"Indirizzo IP","owner":"Responsabile"},"strict":true}`),
				Chain:       []string{"csv", "map-fields", "port-scan", "collect", "markdown-report"},
			},
			{
				Title:       "Due campi annidati da una risposta API",
				Description: "Da {\"data\": {\"version\": \"2.4.1\", \"status\": {\"health\": \"degraded\"}}} ricava {\"versione\": \"2.4.1\", \"stato\": \"degraded\"}, su cui filter decide se avvisare.",
				Config:      json.RawMessage(`{"fields":{"versione":"data.version","stato":"data.status.health"}}`),
				Chain:       []string{"http", "map-fields", "filter", "notify"},
			},
		},
		// none: ricompone il dato in ingresso in memoria, senza rete.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

func (mapFields) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	if len(cfg.Fields) == 0 {
		return plugincontract.Output{}, fmt.Errorf("nessun campo indicato")
	}

	valore, ok := xform.SoloValore(in.Data, "in")
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("nessun dato in ingresso")
	}

	risultato := map[string]any{}
	for nome, path := range cfg.Fields {
		got, trovato := xform.Lookup(valore, path)
		if !trovato {
			if cfg.Strict {
				return plugincontract.Output{}, fmt.Errorf("percorso %q (campo %q) non presente", path, nome)
			}
			continue
		}
		risultato[nome] = got
	}

	render, _ := json.Marshal(risultato)
	return plugincontract.Output{Data: map[string]any{"out": risultato}, Render: render}, nil
}

func main() { serve.Serve(mapFields{}) }
