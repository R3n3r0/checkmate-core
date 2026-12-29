// baseline_diff confronta le porte realmente aperte (da una scansione) con il
// baseline importato (porte attese). È il cuore condizionale del flow: emette
// sulla porta "drift" SOLO quando rileva una differenza, così il nodo di alert
// a valle parte solo in caso di problema.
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

type baselineDiff struct{}

func (baselineDiff) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "baseline-diff",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryDiff,
		Description: "Confronta le porte trovate aperte da una scansione con quelle attese da import-inventory. Emette drift (porte aperte non previste e porte previste ma chiuse) solo se c'è una differenza, così l'allarme a valle parte solo quando serve; altrimenti emette ok. Non richiede strumenti esterni.",
		Inputs: []plugincontract.Port{
			{Name: "baseline", Type: "inventory", Description: "Baseline atteso (da import-inventory)"},
			{Name: "open_ports", Type: "portlist", Description: "Porte realmente aperte (da uno scan)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "drift", Type: "alert", Description: "Differenze rilevate (emesso solo se presenti)"},
			{Name: "ok", Type: "status", Description: "Emesso quando tutto è conforme"},
		},
		UI: plugincontract.ResultUI{Type: "json"},
		Examples: []plugincontract.Example{
			{
				Title:       "Allarme sulle porte fuori inventario",
				Description: "Il flow tipico: import-inventory dice quali porte attendersi, port-scan quali sono aperte davvero. Se coincidono il ramo dell'allarme non parte; se no, alert riceve host, porte inattese e porte mancanti e notify lo consegna.",
				Config:      json.RawMessage(`{}`),
				Chain:       []string{"import-inventory", "port-scan", "baseline-diff", "alert", "notify"},
			},
			{
				Title:       "Inventario verificato con nmap",
				Description: "Stesso confronto con nmap-scan al posto di port-scan, quando nello stesso flow servono anche i servizi e le versioni: baseline-diff usa solo la sua uscita open_ports.",
				Config:      json.RawMessage(`{}`),
				Chain:       []string{"import-inventory", "nmap-scan", "baseline-diff", "alert", "notify"},
			},
			{
				Title:       "Primo flow di prova con hello-scan",
				Description: "Per provare il meccanismo del drift con il plugin d'esempio hello-scan: aggiungendo o togliendo una porta dall'inventario si vede il ramo dell'allarme accendersi e spegnersi.",
				Config:      json.RawMessage(`{}`),
				Chain:       []string{"hello-scan", "import-inventory", "baseline-diff", "alert"},
			},
		},
		// none: confronta due ingressi, senza rete.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

func (baselineDiff) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	expected := toIntSet(baselineField(in.Data["baseline"], "expected"))
	actual := toIntSet(in.Data["open_ports"])
	if expected == nil {
		return plugincontract.Output{}, fmt.Errorf("baseline mancante o senza campo 'expected'")
	}

	var unexpected, missing []int
	for p := range actual {
		if !expected[p] {
			unexpected = append(unexpected, p) // aperta ma non prevista
		}
	}
	for p := range expected {
		if !actual[p] {
			missing = append(missing, p) // dovrebbe essere aperta ma è chiusa
		}
	}
	sort.Ints(unexpected)
	sort.Ints(missing)

	host, _ := baselineField(in.Data["baseline"], "host").(string)
	out := plugincontract.Output{Data: map[string]any{}}
	if len(unexpected) == 0 && len(missing) == 0 {
		// Conforme: emette solo "ok", NON "drift" -> il nodo di alert resta spento.
		out.Data["ok"] = true
		out.Render, _ = json.Marshal(map[string]any{"host": host, "status": "conforme"})
		return out, nil
	}
	// Drift rilevato: emette sulla porta "drift".
	drift := map[string]any{"host": host, "unexpected_open": unexpected, "missing_open": missing}
	out.Data["drift"] = drift
	out.Render, _ = json.Marshal(drift)
	return out, nil
}

// baselineField estrae un campo dal baseline, che può arrivare come map (in-process)
// o come map[string]any deserializzato dal JSON del subprocess.
func baselineField(v any, field string) any {
	if m, ok := v.(map[string]any); ok {
		return m[field]
	}
	return nil
}

func toIntSet(v any) map[int]bool {
	set := map[int]bool{}
	switch xs := v.(type) {
	case []any:
		for _, x := range xs {
			if f, ok := x.(float64); ok {
				set[int(f)] = true
			}
		}
	case []int:
		for _, i := range xs {
			set[i] = true
		}
	case []float64:
		for _, f := range xs {
			set[int(f)] = true
		}
	case nil:
		return nil
	}
	return set
}

var Plugin plugincontract.Plugin = baselineDiff{}

func main() {
	fmt.Fprintln(os.Stderr, "baseline-diff: avviato in modalità subprocess")
	serve.Serve(Plugin)
}
