// detect e' il motore di detection nativo di checkmate come plugin: prende le
// risposte HTTP gia' scaricate (la porta responses di web-crawl) e vi applica
// un ruleset DICHIARATIVO incorporato (plugins/detectengine), emettendo
// finding. Non fa rete: analizza cio' che un altro nodo ha gia' raccolto, per
// questo e' senza effetti e puo' girare anche come .so in-process.
//
// E' il sostituto Go-nativo del matching di nuclei per la coda corta: il
// ruleset e' nel binario, niente template esterni, niente fetch a runtime.
//
// Un solo sorgente, due runtime (come plugins/hello_scan):
//
//	go build -buildmode=plugin -o detect.so ./plugins/detect   # .so in-process
//	go build -o detect          ./plugins/detect               # subprocess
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
	// MinGravita scarta i finding sotto questa gravita (info|low|medium|high|
	// critical). Vuota = tutti.
	MinGravita plugincontract.Severity `json:"min_severity"`
	// Regole sono regole di detection aggiuntive (stesso schema del ruleset
	// embedded), fornite come dati: estendono il ruleset incorporato.
	Regole json.RawMessage `json:"rules,omitempty"`
	// SostituisciBuiltin usa SOLO le Regole in config, ignorando quelle
	// incorporate. Senza Regole non ha effetto.
	SostituisciBuiltin bool `json:"replace_builtin,omitempty"`
}

type detect struct{}

func (detect) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "detect",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryWebAppScan,
		Effects:     []plugincontract.Effect{plugincontract.EffectNone},
		Description: "Applica un ruleset di detection dichiarativo e incorporato alle risposte HTTP gia' scaricate (porta responses di web-crawl) ed emette finding. Nativo in Go, nessun template esterno, nessuna richiesta di rete: il sostituto di nuclei per la coda corta.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "min_severity":{"type":"string","title":"Gravità minima","enum":["info","low","medium","high","critical"],"description":"Scarta i finding sotto questa gravità. Vuoto = tutti"},
    "rules":{"type":"array","title":"Regole aggiuntive","description":"Regole di detection extra (stesso schema del ruleset incorporato): estendono il ruleset","items":{"type":"object"}},
    "replace_builtin":{"type":"boolean","title":"Sostituisci il ruleset incorporato","description":"Usa solo le regole in 'rules', ignorando quelle incorporate"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "responses", Type: "httpresponse", Required: true, Description: "Risposte HTTP da analizzare (status, header, corpo), dalla porta responses di web-crawl, http-exposure o degli altri fetcher"},
			{Name: "rules", Type: plugincontract.TypeAny, Description: "Regole aggiuntive (stesso schema del ruleset): una lista, o il testo JSON. Da un nodo a monte, es. http che scarica un ruleset. Estendono quelle incorporate (replace_builtin per sostituirle)"},
		},
		Outputs: []plugincontract.Port{
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding del ruleset di detection"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"asset", "severity", "title"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Esposizioni note su ogni pagina di un sito",
				Description: "web-crawl visita il sito e, con emit_responses, manda a detect le risposte gia' scaricate; detect vi applica il ruleset (file .git/.env esposti, directory listing, phpinfo, versione del server) senza rifare richieste. collect raccoglie i finding, finding-correlate li raggruppa per host.",
				Config:      json.RawMessage(`{}`),
				Chain:       []string{"web-crawl", "detect", "collect", "finding-correlate"},
			},
			{
				Title:       "Esposizioni gravi dai controlli di http-exposure",
				Description: "http-exposure sonda i percorsi sensibili e con emit_responses passa a detect le risposte gia' scaricate; min_severity high tiene solo le esposizioni gravi (repository, segreti, chiavi, dump). collect le raccoglie e markdown-report le mette in un report.",
				Config:      json.RawMessage(`{"min_severity":"high"}`),
				Chain:       []string{"http-exposure", "detect", "collect", "markdown-report"},
			},
		},
	}
}

func (detect) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.MinGravita != "" && !cfg.MinGravita.Valid() {
		return plugincontract.Output{}, fmt.Errorf("min_severity %q non valida", cfg.MinGravita)
	}
	regolePorta, err := regoleInput(in.Data["rules"])
	if err != nil {
		return plugincontract.Output{}, err
	}
	motore, err := motoreDa(cfg, regolePorta)
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("ruleset non caricabile: %w", err)
	}

	lista := normalizzaRisposte(in.Data["responses"])

	var findings []plugincontract.Finding
	righe := make([]map[string]any, 0)
	visti := map[string]bool{}
	for _, v := range lista {
		if err := ctx.Err(); err != nil {
			return plugincontract.Output{}, err
		}
		url, risp, ok := rispostaDa(v)
		if !ok {
			continue
		}
		for _, e := range motore.Valuta(risp) {
			f, ok := findingDa(motore, url, e)
			if !ok {
				continue
			}
			if cfg.MinGravita != "" && f.Severity.Rank() < cfg.MinGravita.Rank() {
				continue
			}
			if fp := f.Fingerprint(); !visti[fp] {
				visti[fp] = true
				findings = append(findings, f)
				righe = append(righe, map[string]any{"asset": f.Asset, "severity": string(f.Severity), "title": f.Title})
			}
		}
	}

	render, _ := json.Marshal(map[string]any{"rows": righe})
	return plugincontract.Output{
		Data:   map[string]any{plugincontract.FindingsPort: plugincontract.FindingsData(findings)},
		Render: render,
	}, nil
}

// Plugin e' il simbolo esportato usato dal runtime .so (in-process).
var Plugin plugincontract.Plugin = detect{}

func main() {
	fmt.Fprintln(os.Stderr, "detect: avviato in modalità subprocess")
	serve.Serve(Plugin)
}
