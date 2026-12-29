package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// Valori finti, nella forma dei token veri (spezzati perche' gli scanner di
// segreti del repository non li scambino per veri).
var (
	tokenGH     = "ghp_" + "Zx81Kq0Lm2Np4Rt6Vw8Yb1Cd3Fg5Hj7Ka9Qe"
	chiaveSK    = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dcXq"
	segretoAWS  = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYzQ8vW2sT4u"
	esempioAWS  = "AKIA" + "IOSFODNN7EXAMPLE"
	jwtServizio = jwt(`{"iss":"supabase","ref":"abcdefgh","role":"service_role","iat":1700000000}`)
	jwtAnonimo  = jwt(`{"iss":"supabase","ref":"abcdefgh","role":"anon","iat":1700000000,"exp":1900000000}`)
	tuttiFinti  = []string{tokenGH, chiaveSK, segretoAWS, jwtServizio, jwtAnonimo}
)

func jwt(payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(payload)) + "." + "c2lnbmF0dXJhLWRpLXByb3ZhLWZpbnRhLTEyMw"
}

func sito(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head>
<script>window.cfg = {stripe: "%s", demo: "%s"};</script>
<script src="/static/app.js?v=7"></script>
<script src="/static/app.js?v=7"></script>
<script src="https://cdn.terzi.example/lib.js"></script>
<script src="/static/vuoto.js"></script>
</head></html>`, chiaveSK, esempioAWS)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprintf(w, "const t=\"%s\";fetch(\"/api/v1/utenti\");fetch(`/api/v1/ordini/${id}`);\nconst db=\"http://db.corp:5432/x\",ip=\"http://10.0.0.5/admin\";\nconst sb=\"%s\",anon=\"%s\";\nconst logo=\"/img/logo.png\";\n//# sourceMappingURL=app.js.map\n", tokenGH, jwtServizio, jwtAnonimo)
	})
	mux.HandleFunc("/static/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		sorgente := fmt.Sprintf("// configurazione\nexport const aws_secret_access_key = \"%s\";\n", segretoAWS)
		b, _ := json.Marshal(map[string]any{"version": 3, "sources": []string{"webpack:///./src/config.js"}, "sourcesContent": []string{sorgente}, "mappings": "AAAA"})
		w.Write(b)
	})
	mux.HandleFunc("/static/vuoto.js", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func esegui(t *testing.T, cfg string, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := jssecrets{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg), Data: dati})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func perRegola(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	grezza, ok := out.Data[plugincontract.FindingsPort]
	if !ok {
		t.Fatalf("manca l'uscita findings: %v", out.Data["result"])
	}
	var lista []map[string]any
	b, _ := json.Marshal(grezza)
	_ = json.Unmarshal(b, &lista)
	m := map[string]map[string]any{}
	for _, f := range lista {
		if f["kind"] == kindSourceMap {
			m["source-map|"+f["key"].(string)] = f
			continue
		}
		m[f["evidence"].(map[string]any)["rule"].(string)] = f
	}
	return m
}

func chiaviDi(m map[string]map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
