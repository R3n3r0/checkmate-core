package nlbuilder

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/flow"
	"go-va-continous-scanner/services/settings"
)

// finto è un plugin che non fa nulla: serve il manifest.
type finto struct{ m plugincontract.Manifest }

func (f finto) Manifest() plugincontract.Manifest { return f.m }
func (f finto) Runtime() pluginhost.Runtime       { return pluginhost.RuntimeSubprocess }
func (f finto) Execute(context.Context, plugincontract.Input) (plugincontract.Output, error) {
	return plugincontract.Output{}, nil
}
func (f finto) Close() error { return nil }

const chiaveSegreta = "sk-prova-segretissima-1234567890"

// registro con quattro plugin: una catena subdomain-enum → port-scan →
// notify, più un exploit che il costruttore non deve proporre.
func registro(t *testing.T) *pluginhost.Registry {
	t.Helper()
	r := pluginhost.NewRegistry()
	for _, m := range []plugincontract.Manifest{
		{Name: "subdomain-enum", Category: plugincontract.CategoryInventory, Description: "Sottodomini da crt.sh",
			ConfigSchema: json.RawMessage(`{"type":"object","properties":{"domain":{"type":"string","description":"Dominio"},"source":{"type":"string","enum":["crtsh"],"default":"crtsh"}},"required":["domain"]}`),
			Outputs:      []plugincontract.Port{{Name: "hosts", Type: "hosts"}}},
		{Name: "port-scan", Category: plugincontract.CategoryScan, Description: "Porte TCP aperte",
			ConfigSchema: json.RawMessage(`{"type":"object","properties":{"ports":{"type":"string","default":"top100"}}}`),
			Inputs:       []plugincontract.Port{{Name: "hosts", Type: "hosts", Required: true}},
			Outputs:      []plugincontract.Port{{Name: "findings", Type: "findings"}}},
		{Name: "notify", Category: plugincontract.CategoryAlert, Description: "Notifiche",
			ConfigSchema: json.RawMessage(`{"type":"object","properties":{"channel":{"type":"string","enum":["slack","email"]},"webhook_url_env":{"type":"string"},"to":{"type":"array","items":{"type":"string"}},"base_url":{"type":"string","default":"https://hooks.slack.com"}}}`),
			Inputs:       []plugincontract.Port{{Name: "findings", Type: "findings"}}},
		{Name: "exploit-x", Category: plugincontract.CategoryExploit, Description: "Exploit",
			Inputs: []plugincontract.Port{{Name: "findings", Type: "findings"}}},
	} {
		if _, err := r.Register(finto{m}); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// endpoint è un endpoint OpenAI finto: risponde con le risposte in coda,
// una per richiesta, e registra i body ricevuti.
type endpoint struct {
	mu       sync.Mutex
	risposte []func(w http.ResponseWriter, body map[string]any)
	ricevute []map[string]any
	auth     []string
}

func (e *endpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if r.URL.Path != "/v1/chat/completions" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	e.ricevute = append(e.ricevute, body)
	e.auth = append(e.auth, r.Header.Get("Authorization"))
	if len(e.risposte) == 0 {
		http.Error(w, `{"error":{"message":"finite"}}`, 500)
		return
	}
	f := e.risposte[0]
	e.risposte = e.risposte[1:]
	f(w, body)
}

// contenuto risponde con un messaggio il cui contenuto è v in JSON.
func contenuto(v any) func(http.ResponseWriter, map[string]any) {
	return func(w http.ResponseWriter, _ map[string]any) {
		c, _ := json.Marshal(v)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": string(c)}, "finish_reason": "stop"}},
		})
	}
}

func nodo(key, plugin, cfg string) map[string]any {
	return map[string]any{"key": key, "name": "Nodo " + key, "plugin_id": plugin, "config_json": cfg}
}

func edge(from, fp, to, tp string) map[string]any {
	return map[string]any{"from_key": from, "from_port": fp, "to_key": to, "to_port": tp}
}

func valida() map[string]any {
	return map[string]any{
		"name": "Scansione settimanale di acme.it",
		"nodes": []any{
			nodo("n1", "subdomain-enum@subprocess", `{"domain":"acme.it"}`),
			nodo("n2", "port-scan@subprocess", `{}`),
			nodo("n3", "notify@subprocess", `{"channel":"slack","webhook_url_env":"SLACK_WEBHOOK","base_url":"https://hooks.slack.com"}`),
		},
		"edges": []any{edge("n1", "hosts", "n2", "hosts"), edge("n2", "findings", "n3", "findings")},
		"cron":  "0 8 * * 1",
		"notes": "Enumera i sottodomini di acme.it, scansiona le porte e avvisa su Slack.",
	}
}

const richiesta = "Ogni lunedì alle 8 trova i sottodomini di acme.it, scansiona le porte e avvisami su Slack"

func costruttore(t *testing.T, ep *endpoint) *Builder {
	t.Helper()
	srv := httptest.NewServer(ep)
	t.Cleanup(srv.Close)
	reg := registro(t)
	svc := flow.NewService(nil, reg)
	sched := &flow.Scheduler{MinInterval: flow.DefaultMinInterval}
	b := New(reg, svc, sched.ValidaCron, func(context.Context) (settings.Risolta, error) {
		return settings.Risolta{BaseURL: srv.URL + "/v1", APIKey: chiaveSegreta, Model: "modello-prova", AllowHTTP: true, Fonte: settings.FonteUI}, nil
	})
	b.client = srv.Client()
	return b
}

func TestBozzaStructuredOutput(t *testing.T) {
	ep := &endpoint{risposte: []func(http.ResponseWriter, map[string]any){contenuto(valida())}}
	b := costruttore(t, ep)
	bz, err := b.Proponi(context.Background(), richiesta)
	if err != nil {
		t.Fatal(err)
	}
	if !bz.Valid || len(bz.Errors) > 0 {
		t.Fatalf("bozza non valida: %v", bz.Errors)
	}
	if bz.Rounds != 1 || bz.Format != "json_schema" || bz.Model != "modello-prova" || bz.Cron != "0 8 * * 1" {
		t.Fatalf("bozza: %+v", bz)
	}
	if len(bz.Nodes) != 3 || bz.Nodes[2].PosX != 800 || bz.Nodes[0].PosX != 0 {
		t.Fatalf("posizioni: %+v", bz.Nodes)
	}
	if ep.auth[0] != "Bearer "+chiaveSegreta {
		t.Fatalf("header Authorization: %q", ep.auth[0])
	}
	// Lo schema ha l'enum dei plugin installati, senza l'exploit.
	rf, _ := json.Marshal(ep.ricevute[0]["response_format"])
	if !strings.Contains(string(rf), `"json_schema"`) || !strings.Contains(string(rf), "port-scan@subprocess") || strings.Contains(string(rf), "exploit-x") {
		t.Fatalf("response_format: %s", rf)
	}
	msgs, _ := json.Marshal(ep.ricevute[0]["messages"])
	if strings.Contains(string(msgs), "exploit-x") || !strings.Contains(string(msgs), "acme.it") {
		t.Fatalf("messaggi: il catalogo contiene l'exploit o manca la richiesta")
	}
	out, _ := json.Marshal(bz)
	if strings.Contains(string(out), chiaveSegreta) {
		t.Fatal("la chiave è finita nella bozza")
	}
	if len(bz.Warnings) == 0 {
		t.Fatal("manca l'avviso sul trigger da creare dopo il salvataggio")
	}
}

func TestBozzaRipiegaSuJSONMode(t *testing.T) {
	rifiuto := func(w http.ResponseWriter, _ map[string]any) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":{"message":"response_format json_schema non supportato"}}`)
	}
	// In JSON mode il modello manda config_json come oggetto: va bene.
	v := valida()
	v["nodes"].([]any)[0].(map[string]any)["config_json"] = map[string]any{"domain": "acme.it"}
	ep := &endpoint{risposte: []func(http.ResponseWriter, map[string]any){rifiuto, contenuto(v)}}
	bz, err := costruttore(t, ep).Proponi(context.Background(), richiesta)
	if err != nil {
		t.Fatal(err)
	}
	if !bz.Valid || bz.Format != "json_object" || bz.Rounds != 1 {
		t.Fatalf("bozza: valid %v format %s rounds %d errori %v", bz.Valid, bz.Format, bz.Rounds, bz.Errors)
	}
	rf, _ := json.Marshal(ep.ricevute[1]["response_format"])
	if string(rf) != `{"type":"json_object"}` {
		t.Fatalf("seconda richiesta: %s", rf)
	}
}
