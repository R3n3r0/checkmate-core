package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/secretmask"
)

func TestSegretiNelSito(t *testing.T) {
	srv := sito(t)
	out := esegui(t, `{"url":"`+srv.URL+`/","delay_ms":0}`, nil)
	fs := perRegola(t, out)

	attese := map[string]string{
		"stripe-access-token":       "critical",
		"github-pat":                "high",
		"aws-secret-access-key":     "critical",
		"supabase-service-role-key": "critical",
		"jwt":                       "low",
	}
	for regola, sev := range attese {
		f := fs[regola]
		if f == nil {
			t.Errorf("regola %s: nessun finding (%v)", regola, chiaviDi(fs))
			continue
		}
		if f["severity"] != sev || f["asset"] != srv.URL || f["kind"] != kindSegreto {
			t.Errorf("regola %s: %v", regola, f)
		}
		if !strings.HasPrefix(f["key"].(string), regola+"/") {
			t.Errorf("chiave %v non nella forma <regola>/<impronta>", f["key"])
		}
	}
	if f := fs["github-pat"]; f != nil && f["key"] != "github-pat/"+secretmask.Impronta(tokenGH) {
		t.Errorf("chiave github = %v", f["key"])
	}
	if f := fs["aws-secret-access-key"]; f != nil {
		luoghi := fmt.Sprint(f["evidence"].(map[string]any)["locations"])
		if !strings.Contains(luoghi, "app.js.map!./src/config.js:2") {
			t.Errorf("luogo nella source map = %s", luoghi)
		}
	}
	if fs["aws-access-token"] != nil {
		t.Error("la chiave d'esempio della documentazione AWS non e' un segreto")
	}
	if f := fs["source-map|sourcemap/static/app.js.map"]; f == nil || f["severity"] != "low" {
		t.Errorf("source map = %v (%v)", f, chiaviDi(fs))
	}

	// Nessun segreto in chiaro, da nessuna parte.
	var tutto any
	b, _ := json.Marshal(out)
	_ = json.Unmarshal(b, &tutto)
	if secretmask.Trapela(tutto, tuttiFinti...) {
		t.Fatalf("un segreto e' uscito in chiaro: %s", b)
	}

	ep := fmt.Sprint(out.Data["endpoints"])
	for _, atteso := range []string{srv.URL + "/api/v1/utenti", srv.URL + "/api/v1/ordini/$%7Bid%7D"} {
		if !strings.Contains(ep, atteso) {
			t.Errorf("endpoint %s mancante: %s", atteso, ep)
		}
	}
	if strings.Contains(ep, "logo.png") {
		t.Errorf("le immagini non sono endpoint: %s", ep)
	}
	hosts := fmt.Sprint(out.Data["hosts"])
	if !strings.Contains(hosts, "db.corp") || !strings.Contains(hosts, "10.0.0.5") {
		t.Errorf("host interni = %s", hosts)
	}
	res := out.Data["result"].(map[string]any)
	saltati := res["skipped"].(map[string]any)
	if saltati[saltoTerzi] != 1 || saltati[saltoDoppio] != 1 {
		t.Errorf("saltati = %v", saltati)
	}
}

func TestListaDaWebCrawlConCDN(t *testing.T) {
	sitoA := sito(t)
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "var k=\"%s\";", tokenGH)
	}))
	defer cdn.Close()
	cdnURL := strings.Replace(cdn.URL, "127.0.0.1", "localhost", 1)
	lista := []any{sitoA.URL + "/static/app.js", cdnURL + "/bundle.js"}

	// Senza allowlist il CDN (localhost, un altro sito) e' ignorato.
	out := esegui(t, `{"delay_ms":0,"source_maps":false}`, map[string]any{"url": lista})
	if res := out.Data["result"].(map[string]any); res["site"] != sitoA.URL {
		t.Errorf("sito = %v", res["site"])
	}
	if out.Data["result"].(map[string]any)["skipped"].(map[string]any)[saltoTerzi] != 1 {
		t.Errorf("il CDN fuori allowlist va saltato: %v", out.Data["result"])
	}
	// Con l'allowlist si scarica, e i finding vanno al sito indicato.
	out = esegui(t, `{"delay_ms":0,"source_maps":false,"cdn_allowlist":["localhost"],"site":"`+sitoA.URL+`"}`, map[string]any{"url": lista})
	f := perRegola(t, out)["github-pat"]
	if f == nil || f["asset"] != sitoA.URL || f["evidence"].(map[string]any)["occurrences"].(float64) != 2 {
		t.Errorf("finding dal CDN = %v", f)
	}
}

func TestScriptIrraggiungibileNessunFinding(t *testing.T) {
	morto := httptest.NewServer(http.NotFoundHandler())
	u := morto.URL
	morto.Close()
	out := esegui(t, `{"delay_ms":0,"site":"`+u+`"}`, map[string]any{"url": []any{u + "/a.js"}})
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con uno script senza risposta l'uscita findings non va emessa")
	}
	if out.Data["result"].(map[string]any)["incomplete"] == nil {
		t.Error("manca il motivo")
	}
	out = esegui(t, `{"url":"`+u+`","delay_ms":0}`, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con la pagina irraggiungibile l'uscita findings non va emessa")
	}
}
