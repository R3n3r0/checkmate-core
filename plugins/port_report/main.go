// port_report è un plugin d'esempio che consuma l'output di un nodo a monte:
// prende la lista di porte aperte prodotta (es.) da hello-scan e ne genera un
// riepilogo. Serve a dimostrare il passaggio di dati lungo un edge del flow.
//
// Come gli altri plugin, compila sia come .so sia come eseguibile subprocess.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type portReport struct{}

func (portReport) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "port-report",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryHealthcheck,
		Description: "Riceve la lista di porte aperte di uno scanner a monte (hello-scan, port-scan o nmap-scan) e ne scrive un riepilogo di una riga, con il conteggio. Plugin d'esempio: non apre connessioni, non ha configurazione, non richiede strumenti esterni e non emette finding.",
		Inputs: []plugincontract.Port{
			{Name: "open_ports", Type: "portlist", Description: "Porte aperte da riepilogare"},
		},
		Outputs: []plugincontract.Port{
			{Name: "summary", Type: "report", Description: "Riepilogo testuale"},
			{Name: "count", Type: "number", Description: "Numero di porte aperte"},
		},
		UI: plugincontract.ResultUI{Type: "text"},
		Examples: []plugincontract.Example{
			{
				Title:       "Riepilogo del flow d'esempio con hello-scan",
				Description: "Collegato all'uscita open_ports di hello-scan: il risultato è una riga come «3 porte aperte: [22 80 443]», e count porta il numero da solo. Non c'è niente da configurare.",
				Config:      json.RawMessage(`{}`),
				Chain:       []string{"hello-scan", "port-report"},
			},
			{
				Title:       "Riepilogo delle porte di port-scan da notificare",
				Description: "L'uscita open_ports di port-scan ha la stessa forma: port-report ne fa un testo breve, e notify lo consegna così com'è, per esempio a fine scansione notturna.",
				Config:      json.RawMessage(`{}`),
				Chain:       []string{"port-scan", "port-report", "notify"},
			},
		},
		// none: riassume le porte in ingresso, senza aprire connessioni.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

func (portReport) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	ports := toIntSlice(in.Data["open_ports"])
	sort.Ints(ports)

	summary := fmt.Sprintf("%d porte aperte: %v", len(ports), ports)
	render, _ := json.Marshal(map[string]any{"text": summary})

	return plugincontract.Output{
		Data: map[string]any{
			"summary": summary,
			"count":   len(ports),
		},
		Render: render,
	}, nil
}

// toIntSlice normalizza il valore ricevuto: attraversando un edge (o il JSON del
// subprocess) i numeri arrivano come []interface{} di float64, non come []int.
func toIntSlice(v any) []int {
	var out []int
	switch xs := v.(type) {
	case []any:
		for _, x := range xs {
			if f, ok := x.(float64); ok {
				out = append(out, int(f))
			}
		}
	case []int:
		out = append(out, xs...)
	case []float64:
		for _, f := range xs {
			out = append(out, int(f))
		}
	}
	return out
}

// Plugin è il simbolo usato dal runtime .so.
var Plugin plugincontract.Plugin = portReport{}

func main() {
	fmt.Fprintln(os.Stderr, "port-report: avviato in modalità subprocess")
	serve.Serve(Plugin)
}
