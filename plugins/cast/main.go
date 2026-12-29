// cast converte il tipo del dato in ingresso: testo a numero, testo a lista,
// oggetto a JSON e viceversa. Serve quando due plugin utili si scambiano lo
// stesso dato in forme diverse.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/xform"
)

type config struct {
	// A e' il tipo di destinazione: number | string | bool | list | json | object.
	A string `json:"to"`
	// Path individua il valore da convertire. Vuoto = tutto il dato.
	Path string `json:"path"`
	// Separatore per la conversione a lista.
	Separatore string `json:"separator"`
}

type cast struct{}

func (cast) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "cast",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Converte un valore da un tipo all'altro: testo in numero o booleano, testo separato da virgole in lista, oggetto in testo JSON e viceversa. Serve quando un nodo produce il dato in una forma e il successivo lo vuole in un'altra.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "to":{"type":"string","title":"Converti in","enum":["number","string","bool","list","json","object"]},
    "path":{"type":"string","title":"Percorso","description":"Vuoto = tutto il dato in ingresso"},
    "separator":{"type":"string","title":"Separatore","description":"Per la conversione a lista","default":","}
  },
  "required":["to"]
}`),
		Inputs:  []plugincontract.Port{{Name: "in", Type: plugincontract.TypeAny, Description: "Dato da convertire", Required: true}},
		Outputs: []plugincontract.Port{{Name: "out", Type: plugincontract.TypeAny, Description: "Dato convertito"}},
		UI:      plugincontract.ResultUI{Type: "json"},
		Examples: []plugincontract.Example{
			{
				Title:       "Da testo separato da virgole a lista",
				Description: "constant emette \"192.0.2.10, 192.0.2.11, 192.0.2.10\": cast lo trasforma in [\"192.0.2.10\", \"192.0.2.11\", \"192.0.2.10\"], così list-ops può togliere il doppione prima che split avvii una scansione per indirizzo.",
				Config:      json.RawMessage(`{"to":"list","separator":","}`),
				Chain:       []string{"constant", "cast", "list-ops", "split", "port-scan"},
			},
			{
				Title:       "Il risultato di una scansione come testo JSON",
				Description: "Il result di port-scan è un oggetto: cast lo scrive come testo JSON, utile per un canale che accetta solo testo.",
				Config:      json.RawMessage(`{"to":"json"}`),
				Chain:       []string{"port-scan", "cast", "notify"},
			},
			{
				Title:       "JSON arrivato come testo dentro una risposta",
				Description: "Un'API risponde {\"data\": \"[{\\\"host\\\": \\\"www.example.com\\\"}]\"}: il campo data è JSON scritto come testo. cast lo trasforma in una lista vera che split può percorrere.",
				Config:      json.RawMessage(`{"to":"object","path":"data"}`),
				Chain:       []string{"http", "cast", "split", "tls-check"},
			},
		},
		// none: converte il dato in ingresso, senza rete.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

func (cast) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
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
	if cfg.Path != "" {
		v, trovato := xform.Lookup(valore, cfg.Path)
		if !trovato {
			return plugincontract.Output{}, fmt.Errorf("percorso %q non presente", cfg.Path)
		}
		valore = v
	}

	convertito, err := converti(valore, cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}
	render, _ := json.Marshal(map[string]any{"valore": convertito})
	return plugincontract.Output{Data: map[string]any{"out": convertito}, Render: render}, nil
}

func converti(v any, cfg config) (any, error) {
	switch cfg.A {
	case "string":
		return xform.ToString(v), nil
	case "number":
		n, err := strconv.ParseFloat(strings.TrimSpace(xform.ToString(v)), 64)
		if err != nil {
			return nil, fmt.Errorf("%q non e' un numero", xform.ToString(v))
		}
		return n, nil
	case "bool":
		b, err := strconv.ParseBool(strings.TrimSpace(xform.ToString(v)))
		if err != nil {
			return nil, fmt.Errorf("%q non e' un booleano", xform.ToString(v))
		}
		return b, nil
	case "list":
		if l, ok := v.([]any); ok {
			return l, nil
		}
		sep := cfg.Separatore
		if sep == "\\n" {
			sep = "\n"
		}
		if sep == "" {
			sep = ","
		}
		var out []any
		for _, p := range strings.Split(xform.ToString(v), sep) {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out, nil
	case "json":
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		return string(b), nil
	case "object":
		s, ok := v.(string)
		if !ok {
			return v, nil
		}
		var out any
		if err := json.Unmarshal([]byte(s), &out); err != nil {
			return nil, fmt.Errorf("il testo non e' JSON valido: %w", err)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("tipo di destinazione non supportato: %q", cfg.A)
	}
}

func main() { serve.Serve(cast{}) }
