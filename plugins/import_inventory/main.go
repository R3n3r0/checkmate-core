// import_inventory è un plugin "sorgente": importa l'inventario di un asset —
// quale host e quali porte DOVREBBERO essere aperte — e lo emette come baseline
// da confrontare a valle con una scansione reale.
//
// Nell'orchestratore rappresenta il "default importato": lo si configura una
// volta nel flow, e il nodo di diff lo usa come riferimento a ogni esecuzione.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type config struct {
	Host          string `json:"host"`
	ExpectedPorts []int  `json:"expected_ports"`
}

type importInventory struct{}

func (importInventory) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "import-inventory",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryInventory,
		Description: "Dichiara quali porte dovrebbero essere aperte su un host e le passa a valle come inventario atteso. Si collega a baseline-diff, insieme a una scansione, per accorgersi di porte aperte o chiuse senza motivo. Non si connette a nulla e non richiede strumenti esterni.",
		// none: emette l'inventario scritto nella config, senza connettersi.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Host"},
    "expected_ports":{"type":"array","title":"Porte attese aperte","items":{"type":"integer"}}
  },
  "required":["host","expected_ports"]
}`),
		Outputs: []plugincontract.Port{{Name: "baseline", Type: "inventory", Description: "Host + porte attese"}},
		UI:      plugincontract.ResultUI{Type: "json"},
		Examples: []plugincontract.Example{
			{
				Title:       "Server web: solo 80 e 443",
				Description: "L'inventario di un server web pubblico. port-scan controlla le porte reali dello stesso host e baseline-diff le confronta con queste: se compare la 22 o la 3306, o se la 443 si chiude, alert fa partire la notifica.",
				Config:      json.RawMessage(`{"host":"192.0.2.10","expected_ports":[80,443]}`),
				Chain:       []string{"import-inventory", "port-scan", "baseline-diff", "alert", "notify"},
			},
			{
				Title:       "Server di posta con accesso SSH",
				Description: "Un server di posta deve esporre SMTP, submission, IMAPS e SSH per l'amministrazione. Con nmap-scan come scansione, ogni porta in più (un pannello web, un database) o in meno arriva come drift.",
				Config:      json.RawMessage(`{"host":"mail.example.com","expected_ports":[22,25,465,587,993]}`),
				Chain:       []string{"import-inventory", "nmap-scan", "baseline-diff", "alert", "notify"},
			},
			{
				Title:       "Host che non deve esporre nessuna porta",
				Description: "Per una macchina che dall'esterno deve risultare chiusa: con la lista vuota (scritta come [], non omessa) qualunque porta aperta trovata dalla scansione è un drift.",
				Config:      json.RawMessage(`{"host":"203.0.113.50","expected_ports":[]}`),
				Chain:       []string{"import-inventory", "port-scan", "baseline-diff", "alert"},
			},
		},
	}
}

func (importInventory) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.Host == "" {
		return plugincontract.Output{}, fmt.Errorf("host mancante")
	}
	baseline := map[string]any{"host": cfg.Host, "expected": cfg.ExpectedPorts}
	render, _ := json.Marshal(baseline)
	return plugincontract.Output{Data: map[string]any{"baseline": baseline}, Render: render}, nil
}

var Plugin plugincontract.Plugin = importInventory{}

func main() {
	fmt.Fprintln(os.Stderr, "import-inventory: avviato in modalità subprocess")
	serve.Serve(Plugin)
}
