// constant è un nodo sorgente: non riceve nulla ed emette un valore fisso,
// scritto nella configurazione. Serve a dare un ingresso a un nodo che ne
// richiede uno senza doverlo per forza collegare a una scansione.
package main

import (
	"context"
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type config struct {
	// Value è il valore da emettere: qualunque JSON, oppure testo semplice.
	Value json.RawMessage `json:"value"`
}

type constant struct{}

func (constant) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "constant",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Emette un valore fisso scritto nella configurazione: un host, un elenco di indirizzi, un oggetto JSON. Serve come punto di partenza di un workflow, o per dare a un nodo un ingresso che non arriva da una scansione.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "value":{"type":"string","format":"textarea","title":"Valore","description":"JSON (es. [\"127.0.0.1\"]) oppure testo semplice"}
  },
  "required":["value"]
}`),
		Outputs: []plugincontract.Port{{Name: "out", Type: plugincontract.TypeAny, Description: "Il valore configurato"}},
		UI:      plugincontract.ResultUI{Type: "json"},
		Examples: []plugincontract.Example{
			{
				Title:       "Elenco di host da scansionare",
				Description: "Una lista JSON di indirizzi: split ne fa un giro per indirizzo e port-scan li scansiona uno alla volta; collect riunisce i finding per il report.",
				Config:      json.RawMessage(`{"value":"[\"192.0.2.10\", \"192.0.2.11\", \"192.0.2.12\"]"}`),
				Chain:       []string{"constant", "split", "port-scan", "collect", "markdown-report"},
			},
			{
				Title:       "Un dominio da controllare",
				Description: "Testo semplice: dns-mail riceve example.com sul suo ingresso e verifica MX, SPF, DMARC e il resto senza bisogno di scriverlo nella sua configurazione.",
				Config:      json.RawMessage(`{"value":"example.com"}`),
				Chain:       []string{"constant", "dns-mail", "markdown-report", "notify"},
			},
			{
				Title:       "Porte attese di un host",
				Description: "Un oggetto con host ed expected va sull'ingresso baseline di baseline-diff; port-scan dà le porte aperte. Se non coincidono, alert e notify avvisano.",
				Config:      json.RawMessage(`{"value":"{\"host\": \"192.0.2.10\", \"expected\": [22, 443]}"}`),
				Chain:       []string{"constant", "port-scan", "baseline-diff", "alert", "notify"},
			},
		},
		// none: emette il valore della config.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

func (constant) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	if len(cfg.Value) == 0 {
		return plugincontract.Output{}, fmt.Errorf("valore mancante")
	}

	// Il campo arriva come stringa dal form: se contiene JSON valido lo si usa
	// come struttura, altrimenti resta testo. Così si può scrivere sia
	// 127.0.0.1 sia ["127.0.0.1", "10.0.0.1"].
	var valore any
	if err := json.Unmarshal(cfg.Value, &valore); err != nil {
		valore = string(cfg.Value)
	}
	if s, ok := valore.(string); ok {
		var annidato any
		if err := json.Unmarshal([]byte(s), &annidato); err == nil {
			valore = annidato
		}
	}

	render, _ := json.Marshal(map[string]any{"valore": valore})
	return plugincontract.Output{Data: map[string]any{"out": valore}, Render: render}, nil
}

func main() { serve.Serve(constant{}) }
