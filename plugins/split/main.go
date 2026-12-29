// split prende una lista e ne manda gli elementi nel flow uno alla volta, come
// fa csv con le righe. Serve quando la lista arriva gia' pronta da un altro
// nodo: le porte aperte di una scansione, i pacchetti di un inventario.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/xform"
)

type config struct {
	// Path individua la lista dentro il dato in ingresso. Vuoto = il dato stesso.
	Path string `json:"path"`
	// Separatore: se il dato e' testo, lo divide (es. "," oppure "\n").
	Separatore string `json:"separator"`
}

type split struct{}

func (split) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "split",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Fa girare i nodi successivi una volta per ogni elemento di una lista, per esempio una scansione per ogni host. Accetta una lista o un testo da dividere con un separatore. Per riunire i risultati alla fine si usa collect.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "path":{"type":"string","title":"Percorso della lista","description":"Vuoto = il dato in ingresso e' gia' la lista"},
    "separator":{"type":"string","title":"Separatore","description":"Se il dato e' testo, con cosa dividerlo (es. , oppure \\n)"}
  }
}`),
		Inputs:  []plugincontract.Port{{Name: "in", Type: plugincontract.TypeAny, Description: "Lista da percorrere", Required: true}},
		Outputs: []plugincontract.Port{{Name: "out", Type: plugincontract.TypeAny, Description: "Un elemento per giro"}},
		UI:      plugincontract.ResultUI{Type: "json"},
		Examples: []plugincontract.Example{
			{
				Title:       "Una scansione per ogni host di un elenco",
				Description: "constant emette \"192.0.2.10, 192.0.2.11, 192.0.2.12\": split lo divide alla virgola e port-scan gira tre volte, una per indirizzo. collect riunisce poi i finding in un report unico.",
				Config:      json.RawMessage(`{"separator":","}`),
				Chain:       []string{"constant", "split", "port-scan", "collect", "markdown-report", "notify"},
			},
			{
				Title:       "Un controllo TLS per ogni host dell'inventario",
				Description: "http legge da una CMDB {\"hosts\": [{\"name\": \"www.example.com\"}, ...]}: split percorre la lista in hosts e tls-check, con host_path \"name\", controlla un host alla volta.",
				Config:      json.RawMessage(`{"path":"hosts"}`),
				Chain:       []string{"http", "split", "tls-check", "collect", "markdown-report"},
			},
			{
				Title:       "Un dominio per riga",
				Description: "Un elenco di domini scritto uno per riga in constant diventa un giro di dns-mail per dominio. Le righe vuote vengono saltate.",
				Config:      json.RawMessage(`{"separator":"\\n"}`),
				Chain:       []string{"constant", "split", "dns-mail", "collect", "markdown-report"},
			},
		},
		// none: divide la lista in ingresso, senza rete.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

func (split) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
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
			return plugincontract.Output{}, fmt.Errorf("percorso %q non presente nel dato in ingresso", cfg.Path)
		}
		valore = v
	}

	var elementi []any
	switch v := valore.(type) {
	case []any:
		elementi = v
	case string:
		sep := cfg.Separatore
		if sep == "\\n" {
			sep = "\n"
		}
		if sep == "" {
			return plugincontract.Output{}, fmt.Errorf("il dato e' testo: indica un separatore per dividerlo")
		}
		for _, pezzo := range strings.Split(v, sep) {
			pezzo = strings.TrimSpace(pezzo)
			if pezzo != "" {
				elementi = append(elementi, pezzo)
			}
		}
	default:
		return plugincontract.Output{}, fmt.Errorf("il dato in ingresso non e' una lista")
	}

	render, _ := json.Marshal(map[string]any{"elementi": len(elementi)})
	return plugincontract.Output{
		Items: elementi, ItemsPort: "out",
		Data:   map[string]any{"conteggio": len(elementi)},
		Render: render,
	}, nil
}

func main() { serve.Serve(split{}) }
