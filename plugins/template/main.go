// template compone una stringa a partire dai campi del dato in ingresso,
// sostituendo i segnaposto {percorso}. Serve prima di un nodo di alert o di una
// chiamata HTTP, dove servono frasi e non oggetti.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/xform"
)

type config struct {
	// Testo con i segnaposto, es. "host {host}: {conteggio} porte aperte".
	Testo string `json:"template"`
	// Mancante e' cio' che si scrive al posto di un campo assente.
	Mancante string `json:"missing"`
}

var segnaposto = regexp.MustCompile(`\{([^{}]+)\}`)

type tmpl struct{}

func (tmpl) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "template",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Compone un testo mettendo i valori del dato in ingresso al posto dei segnaposto fra graffe, per esempio \"host {host}: porte aperte {open_csv}\". Serve a preparare il messaggio di una notifica, il titolo di un ticket o il corpo di una chiamata HTTP.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "template":{"type":"string","title":"Testo","description":"Usa {percorso.al.campo} per inserire un valore"},
    "missing":{"type":"string","title":"Se il campo manca","default":""}
  },
  "required":["template"]
}`),
		Inputs:  []plugincontract.Port{{Name: "in", Type: plugincontract.TypeAny, Description: "Dato da cui pescare i campi", Required: true}},
		Outputs: []plugincontract.Port{{Name: "out", Type: "report", Description: "Testo composto"}},
		UI:      plugincontract.ResultUI{Type: "text"},
		Examples: []plugincontract.Example{
			{
				Title:       "Riepilogo di una scansione",
				Description: "Sul result di port-scan scrive per esempio \"Scansione di 192.0.2.10: 100 porte controllate, aperte: 22,443\", pronto per notify.",
				Config:      json.RawMessage(`{"template":"Scansione di {host}: {scanned} porte controllate, aperte: {open_csv}","missing":"nessuna"}`),
				Chain:       []string{"port-scan", "template", "notify"},
			},
			{
				Title:       "Messaggio per porte non previste",
				Description: "Sul drift di baseline-diff: \"192.0.2.10: porte aperte non previste [3389], porte attese chiuse []\". Il nodo parte solo quando c'è una differenza.",
				Config:      json.RawMessage(`{"template":"{host}: porte aperte non previste {unexpected_open}, porte attese chiuse {missing_open}"}`),
				Chain:       []string{"port-scan", "baseline-diff", "template", "notify"},
			},
			{
				Title:       "Sito non raggiungibile",
				Description: "Sull'uscita down di reach: \"shop.example.com non raggiungibile: DNS: no such host\". Se manca il dettaglio si scrive \"motivo sconosciuto\".",
				Config:      json.RawMessage(`{"template":"{target} non raggiungibile: {detail}","missing":"motivo sconosciuto"}`),
				Chain:       []string{"csv", "reach", "template", "notify"},
			},
		},
		// none: compone un testo dai dati in ingresso, senza rete.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

func (tmpl) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	if strings.TrimSpace(cfg.Testo) == "" {
		return plugincontract.Output{}, fmt.Errorf("testo mancante")
	}

	valore, ok := xform.SoloValore(in.Data, "in")
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("nessun dato in ingresso")
	}

	testo := segnaposto.ReplaceAllStringFunc(cfg.Testo, func(m string) string {
		path := strings.TrimSpace(m[1 : len(m)-1])
		v, trovato := xform.Lookup(valore, path)
		if !trovato || v == nil {
			return cfg.Mancante
		}
		return xform.ToString(v)
	})

	render, _ := json.Marshal(map[string]any{"text": testo})
	return plugincontract.Output{Data: map[string]any{"out": testo}, Render: render}, nil
}

func main() { serve.Serve(tmpl{}) }
