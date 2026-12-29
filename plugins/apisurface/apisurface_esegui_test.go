package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

func TestEseguiSitoCompleto(t *testing.T) {
	s := &sito{}
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	defer srv.Close()

	out := esegui(t, `{"url":"`+srv.URL+`","probe":true}`, nil)
	fs := findingsDi(t, out)

	attesi := map[string]plugincontract.Severity{
		"spec/openapi.json":                      plugincontract.SeverityLow,
		"op-unauth/GET/public":                   plugincontract.SeverityMedium, // confermata dal probe
		"op-unauth/GET/health":                   plugincontract.SeverityMedium, // dichiarata protetta, ma risponde
		"op-unauth/POST/items":                   plugincontract.SeverityMedium, // scrittura anonima
		"op-unauth/DELETE/items/{id}":            plugincontract.SeverityMedium,
		"server-http/legacy.example.com":         plugincontract.SeverityMedium,
		"server-staging/staging-api.example.com": plugincontract.SeverityLow,
		"server-internal/10.1.2.3":               plugincontract.SeverityLow,
		"graphql/introspection":                  plugincontract.SeverityMedium,
		"graphql/ide":                            plugincontract.SeverityLow,
		"docs-ui/swagger-ui":                     plugincontract.SeverityInfo,
	}
	for k, sev := range attesi {
		f, ok := fs[k]
		if !ok {
			t.Errorf("finding %s mancante", k)
			continue
		}
		if f["severity"] != string(sev) {
			t.Errorf("%s: gravita' %v, attesa %s", k, f["severity"], sev)
		}
		if !strings.HasPrefix(f["asset"].(string), "http://127.0.0.1:") || strings.Contains(f["asset"].(string), "/openapi") {
			t.Errorf("%s: asset %v", k, f["asset"])
		}
	}
	// /secure risponde 401: la specifica dice il vero, nessun finding.
	if _, ok := fs["op-unauth/GET/secure"]; ok {
		t.Error("GET /secure protetta riportata come aperta")
	}
	for k := range fs {
		if _, ok := attesi[k]; !ok {
			t.Errorf("finding inatteso %s", k)
		}
	}

	// Nessun segreto della specifica (l'esempio del token) in uscita.
	tutto, _ := json.Marshal(out.Data)
	if strings.Contains(string(tutto), "segreto") || strings.Contains(string(tutto), "eyJhbGci") {
		t.Error("un esempio di token della specifica e' finito in uscita")
	}

	// Il probe resta sullo stesso host e non chiama operazioni con parametri.
	s.mu.Lock()
	for _, v := range s.visti {
		if strings.Contains(v, "{") || strings.HasPrefix(v, "DELETE") || v == "POST /api/items" {
			t.Errorf("richiesta non ammessa: %s", v)
		}
	}
	for _, h := range s.headers {
		if h.Get("Authorization") != "" || h.Get("Cookie") != "" {
			t.Error("richiesta con credenziali")
		}
	}
	s.mu.Unlock()

	res := out.Data["result"].(map[string]any)
	if res["probes"].(int) < 3 {
		t.Errorf("probe: %v", res["probes"])
	}
	if out.Data["spec"] == nil {
		t.Error("uscita spec assente")
	}
	ops := out.Data["operations"].([]any)
	if len(ops) != 7+3 {
		t.Errorf("operazioni: %d", len(ops))
	}

	// Relazioni: sito -> api -> operazioni, api -> server esterni, finding.
	rel := findingkit.RaccogliRelazioni(out.Data, findingkit.PortaRelazioni)
	if rel.Scartate > 0 || len(rel.Relazioni) == 0 {
		t.Fatalf("relazioni: %d valide, %d scartate", len(rel.Relazioni), rel.Scartate)
	}
	tipi := map[string]int{}
	for _, r := range rel.Relazioni {
		tipi[r.Tipo]++
	}
	if tipi[findingkit.RelEspone] == 0 || tipi[findingkit.RelInstrada] != 3 || tipi[findingkit.RelHaFinding] < len(fs) {
		t.Errorf("tipi di relazione: %v", tipi)
	}
	var render map[string]any
	if err := json.Unmarshal(out.Render, &render); err != nil || render["nodes"] == nil {
		t.Errorf("render del grafo: %s", out.Render)
	}
}

func TestEseguiSenzaProbe(t *testing.T) {
	s := &sito{gqlOff: true}
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	defer srv.Close()
	out := esegui(t, `{"url":"`+srv.URL+`","docs_ui":false}`, nil)
	fs := findingsDi(t, out)
	// Senza probe solo cio' che la specifica dichiara.
	if f := fs["op-unauth/GET/public"]; f == nil || f["severity"] != "low" {
		t.Errorf("GET /public: %v", f)
	}
	if _, ok := fs["op-unauth/GET/health"]; ok {
		t.Error("GET /health dichiarata protetta riportata senza probe")
	}
	if _, ok := fs["graphql/introspection"]; ok {
		t.Error("introspection su un sito senza GraphQL")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.visti {
		if v == "GET /api/health" || v == "GET /api/secure" || v == "GET /api/public" {
			t.Errorf("probe spento ma richiesta %s", v)
		}
	}
}

func TestURLDalDato(t *testing.T) {
	s := &sito{}
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	defer srv.Close()
	out := esegui(t, `{"url_path":"url","graphql":false,"docs_ui":false}`, map[string]any{"url": map[string]any{"url": srv.URL + "/qualcosa"}})
	if _, ok := findingsDi(t, out)["spec/openapi.json"]; !ok {
		t.Error("spec non trovata dalla URL in ingresso")
	}
}

func TestIrraggiungibileNessunFinding(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	out := esegui(t, `{"url":"`+u+`","timeout_ms":5000}`, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Error("findings emessi senza risposte")
	}
	res := out.Data["result"].(map[string]any)
	if res["error"] == nil {
		t.Errorf("errore assente: %v", res)
	}
}

func TestRispostaParzialeNessunFinding(t *testing.T) {
	// Il server chiude la connessione sui POST GraphQL: un controllo senza
	// risposta, quindi niente findings.
	s := &sito{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			hj, _ := w.(http.Hijacker)
			c, _, _ := hj.Hijack()
			c.Close()
			return
		}
		s.handler(w, r)
	}))
	defer srv.Close()
	out := esegui(t, `{"url":"`+srv.URL+`","docs_ui":false}`, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Error("findings emessi con un controllo senza risposta")
	}
	if out.Data["result"].(map[string]any)["incomplete"] == nil {
		t.Error("motivo dell'esito incompleto assente")
	}
}
