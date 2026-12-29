package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Con un processo vero: uno script "java" registra argomenti, ambiente,
// configurazione, piano e specifica, e scrive il rapporto.
func TestZAPFinto(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("serve /bin/sh")
	}
	zapFinto(t)
	sito := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/openapi.json" {
			fmt.Fprint(w, `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{},"put":{}},"/b":{"delete":{}}}}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer sito.Close()
	reg := t.TempDir()
	rap := scriviRapporto(t, t.TempDir(), sito.URL)
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + reg + "/args.txt'\n" +
		"env > '" + reg + "/env.txt'\n" +
		"while [ $# -gt 0 ]; do case \"$1\" in -autorun) plan=\"$2\";; -configfile) conf=\"$2\";; esac; shift; done\n" +
		"d=$(dirname \"$plan\")\n" +
		"cp \"$conf\" '" + reg + "/conf.txt'; cp \"$plan\" '" + reg + "/plan.yaml'\n" +
		"[ -f \"$d/openapi.json\" ] && cp \"$d/openapi.json\" '" + reg + "/openapi.json'\n" +
		"cp '" + rap + "' \"$d/report/zap-report.json\"\n" +
		"echo 'Automation plan succeeded!'\n"
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "java"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("ZAP_SEGRETO", "non-deve-arrivare")

	out, err := esegui(t, `{"target":"`+sito.URL+`/"}`, map[string]any{"spec": map[string]any{"url": sito.URL + "/openapi.json", "format": "openapi"}}, proxyProva)
	if err != nil {
		t.Fatal(err)
	}
	if fs, _ := out.Data[plugincontract.FindingsPort].([]any); len(fs) != 4 {
		t.Fatalf("findings = %v; result %v", out.Data[plugincontract.FindingsPort], out.Data["result"])
	}
	args, _ := os.ReadFile(filepath.Join(reg, "args.txt"))
	righe := strings.Split(strings.TrimSpace(string(args)), "\n")
	if !slices.Contains(righe, "-cmd") || !slices.Contains(righe, "-silent") || strings.Contains(string(args), "0123456789abcdef0123456789abcdef") {
		t.Errorf("argomenti: %v", righe)
	}
	env, _ := os.ReadFile(filepath.Join(reg, "env.txt"))
	if strings.Contains(string(env), "ZAP_SEGRETO") || strings.Contains(string(env), "HTTP_PROXY") || !strings.Contains(string(env), "MALLOC_ARENA_MAX=2") {
		t.Errorf("ambiente: %s", env)
	}
	conf, _ := os.ReadFile(filepath.Join(reg, "conf.txt"))
	if !strings.Contains(string(conf), "httpProxy.password=0123456789abcdef0123456789abcdef") {
		t.Errorf("configurazione senza il proxy: %s", conf)
	}
	spec, _ := os.ReadFile(filepath.Join(reg, "openapi.json"))
	if !strings.Contains(string(spec), `"get"`) || strings.Contains(string(spec), `"put"`) || strings.Contains(string(spec), `"delete"`) {
		t.Errorf("specifica passata a ZAP: %s", spec)
	}
	plan, _ := os.ReadFile(filepath.Join(reg, "plan.yaml"))
	if !strings.Contains(string(plan), "type: openapi") || strings.Contains(string(plan), "activeScan") {
		t.Errorf("piano: %s", plan)
	}
	res := out.Data["result"].(map[string]any)
	if s := res["spec"].(map[string]any); s["operations"] != 1 || s["dropped_operations"] != 2 {
		t.Errorf("spec nel risultato: %v", s)
	}
	if res["zap_version"] != "2.17.0" {
		t.Errorf("versione: %v", res["zap_version"])
	}
}

func TestSpecNonUtilizzabileFerma(t *testing.T) {
	zapFinto(t)
	sito := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"openapi":"3.0.0","paths":{"/a":{"post":{}}}}`)
	}))
	defer sito.Close()
	prima := eseguiZAP
	eseguiZAP = func(context.Context, esecuzione) ([]byte, []byte, error) {
		return nil, nil, errors.New("non doveva partire")
	}
	defer func() { eseguiZAP = prima }()
	_, err := esegui(t, `{"target":"`+sito.URL+`","spec_url":"`+sito.URL+`/openapi.json"}`, nil, proxyProva)
	if err == nil || !strings.Contains(err.Error(), "GET o HEAD") {
		t.Fatalf("errore atteso, avuto %v", err)
	}
}

// ZAP 2.17 senza un add-on obbligatorio scrive su stderr una riga senza la
// parola "error": e' quella da riportare, non l'ultima INFO di stdout.
func TestUltimaRigaUtileAddOnMancante(t *testing.T) {
	stdout := []byte("247 [main] INFO  org.parosproxy.paros.Constant - Creating directory /tmp/zap/home/plugin\n")
	stderr := []byte("Failed to start ZAP. The mandatory add-on was not found: callhome\nRefer to https://www.zaproxy.org/docs/developer/ if you are building ZAP from source.\n")
	if got := ultimaRigaUtile(stdout, stderr); !strings.Contains(got, "mandatory add-on") {
		t.Fatalf("riga = %q, attesa quella dell'add-on mancante", got)
	}
	if got := ultimaRigaUtile(stdout, []byte("solo un avviso\n")); got != "solo un avviso" {
		t.Fatalf("senza righe di errore va preferito stderr, riga = %q", got)
	}
}

// Un avviso sistemico (la stessa CSP debole su ogni pagina) e' un solo
// finding per sito anche con group_by path, con tutte le pagine contate; gli
// altri restano uno per modello di path.
func TestAvvisiSistemici(t *testing.T) {
	b, _ := Bersaglio("https://blog.example.com/")
	cfg, _ := leggiConfig(nil)
	imp, _ := Valida(cfg)
	csp := avvisoGrez{PluginID: "10055", AlertRef: "10055-5", Alert: "CSP: script-src unsafe-inline", Rischio: "2", Confidenza: "2", Sistemico: true}
	commenti := avvisoGrez{PluginID: "10027", AlertRef: "10027", Alert: "Suspicious Comments", Rischio: "0", Confidenza: "1"}
	for i := range 89 {
		csp.Istanze = append(csp.Istanze, istanzaGrez{URI: fmt.Sprintf("https://blog.example.com/tags/tag%d/", i), Metodo: "GET"})
	}
	commenti.Istanze = []istanzaGrez{{URI: "https://blog.example.com/about/", Metodo: "GET"}, {URI: "https://blog.example.com/posts/uno/", Metodo: "GET"}}
	j, _ := json.Marshal(map[string]any{"site": []map[string]any{{"@name": "https://blog.example.com", "alerts": []avvisoGrez{csp, commenti}}}})
	r := &rapportoZAP{}
	if err := json.Unmarshal(j, r); err != nil {
		t.Fatal(err)
	}
	imp.minRischio = 0
	e := Avvisi(r, b, imp)
	chiavi := map[string]plugincontract.Finding{}
	for _, f := range e.Finding {
		chiavi[f.Key] = f
	}
	f, ok := chiavi["10055-5/*"]
	if !ok || len(e.Finding) != 3 {
		t.Fatalf("attesi 10055-5/* e due finding per path, avuti %v", e.Righe)
	}
	if f.Evidence["count"] != 89 || f.Evidence["systemic"] != true || f.Title != "CSP: script-src unsafe-inline su 89 pagine" {
		t.Errorf("finding sistemico: titolo %q, evidence %v", f.Title, f.Evidence)
	}
	for _, k := range []string{"10027/about", "10027/posts/uno"} {
		if _, ok := chiavi[k]; !ok {
			t.Errorf("manca %s", k)
		}
	}
	if !strings.Contains(ConfigurazioneZAP(proxyZAP{host: "127.0.0.1", porta: 1}, "k"), "alert.systemicLimit=1000\n") {
		t.Error("alert.systemicLimit assente dalla configurazione di ZAP")
	}
}
