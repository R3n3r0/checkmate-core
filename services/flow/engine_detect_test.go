package flow

import (
	"context"
	"net/http"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/detectengine"
	"go-va-continous-scanner/plugins/httpresp"
)

// TestEngineCatenaDetect prova la catena nativa fetcher -> detect -> collect
// DENTRO il motore di flow reale (NewEngine), non a pezzi separati: un nodo
// fetcher emette la porta `responses` con lo stesso payload (httpresp.Risposta)
// che producono web-crawl/http-exposure; il nodo detect vi applica il ruleset
// incorporato vero (detectengine.Builtin) ed emette finding sulla porta
// `findings`; un nodo collect li aggrega una volta sola. Verifica che l'engine
// instradi le porte giuste e che il ruleset scatti sulle firme reali senza
// falsi positivi sulla pagina pulita.
//
// L'ABI del plugin detect nei due runtime (.so in-process e subprocess) e'
// coperta altrove; qui si prova l'innesto della capacita' nativa nel motore
// continuo (lo stesso che gli scheduler cron fanno girare periodicamente).
func TestEngineCatenaDetect(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "fetcher", PluginID: "fetcher"},
			{Model: gormID(2), Name: "detect", PluginID: "detect"},
			{Model: gormID(3), Name: "collect", PluginID: "collect"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "responses", ToNodeID: 2, ToPort: "responses"},
			{FromNodeID: 2, FromPort: plugincontract.FindingsPort, ToNodeID: 3, ToPort: "findings"},
		},
	}

	risposte := []any{
		httpresp.Risposta{URL: "https://ex.test/.git/HEAD", Status: 200, Corpo: "ref: refs/heads/main\n"},
		httpresp.Risposta{URL: "https://ex.test/wp-config.php", Status: 200, Corpo: "<?php define('DB_PASSWORD', 's3cr3t');"},
		httpresp.Risposta{URL: "https://ex.test/", Status: 200, Corpo: "<html><body>ciao</body></html>"},
	}

	var emessi []plugincontract.Finding
	var raccolti int
	exec := executorConManifest{
		aggregano: map[string]bool{"collect": true},
		fakeExecutor: fakeExecutor{fn: func(id string, in plugincontract.Input) (plugincontract.Output, error) {
			switch id {
			case "fetcher":
				return plugincontract.Output{Data: map[string]any{"responses": risposte}}, nil
			case "detect":
				emessi = valutaRisposte(t, in.Data["responses"])
				return plugincontract.Output{
					Data: map[string]any{plugincontract.FindingsPort: plugincontract.FindingsData(emessi)},
				}, nil
			case "collect":
				if lista, ok := in.Data["findings"].([]any); ok {
					raccolti = len(lista)
				}
				return plugincontract.Output{Data: map[string]any{"out": in.Data["findings"]}}, nil
			}
			t.Fatalf("plugin inatteso: %s", id)
			return plugincontract.Output{}, nil
		}},
	}

	res := NewEngine(exec).Run(context.Background(), wf)
	if res.Status != model.RunSuccess {
		t.Fatalf("stato %s: %v", res.Status, res.Err)
	}

	chiavi := map[string]plugincontract.Severity{}
	for _, f := range emessi {
		chiavi[f.Key] = f.Severity
	}
	if _, ok := chiavi["exposed-git-head"]; !ok {
		t.Error("detect doveva segnalare exposed-git-head sulla risposta .git/HEAD")
	}
	if g := chiavi["exposed-wp-config"]; g != "critical" {
		t.Errorf("exposed-wp-config atteso critical, ottenuto %q", g)
	}
	for _, f := range emessi {
		if f.Asset == "https://ex.test/" {
			t.Errorf("falso positivo sulla pagina pulita: %s", f.Key)
		}
	}
	if raccolti != len(emessi) || raccolti == 0 {
		t.Fatalf("collect doveva ricevere i %d finding aggregati, ne ha visti %d", len(emessi), raccolti)
	}
}

// valutaRisposte riproduce il nucleo del nodo detect: dal payload della porta
// responses costruisce le Risposta e applica il ruleset incorporato reale.
func valutaRisposte(t *testing.T, v any) []plugincontract.Finding {
	t.Helper()
	lista, _ := v.([]any)
	motore, err := detectengine.Builtin()
	if err != nil {
		t.Fatalf("ruleset: %v", err)
	}
	var out []plugincontract.Finding
	for _, e := range lista {
		r, ok := e.(httpresp.Risposta)
		if !ok {
			continue
		}
		hdr := http.Header{}
		for k, vs := range r.Header {
			hdr[http.CanonicalHeaderKey(k)] = vs
		}
		risp := detectengine.Risposta{Stato: r.Status, Header: hdr, Corpo: []byte(r.Corpo)}
		for _, es := range motore.Valuta(risp) {
			reg, _ := motore.Dettagli(es.RegolaID)
			out = append(out, plugincontract.Finding{
				Asset: r.URL, Kind: reg.Kind, Key: es.RegolaID,
				Severity: reg.Gravita, Title: reg.Titolo,
			})
		}
	}
	return out
}
