package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// --- Execute con nuclei sostituito ---------------------------------------

// ambienteTest punta i template a una directory temporanea e sostituisce
// l'esecuzione di nuclei; ritorna un server raggiungibile come bersaglio.
func ambienteTest(t *testing.T, esegui func(context.Context, []string) ([]byte, []byte, error)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	t.Cleanup(srv.Close)
	dir, esec := dirTemplate, eseguiNuclei
	dirTemplate = t.TempDir()
	eseguiNuclei = func(ctx context.Context, args []string, _ string) ([]byte, []byte, error) { return esegui(ctx, args) }
	t.Cleanup(func() { dirTemplate, eseguiNuclei = dir, esec })
	return srv
}

func esegui(t *testing.T, cfg string) (plugincontract.Output, error) {
	t.Helper()
	return nucleiscan{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg)})
}

func TestExecuteFinding(t *testing.T) {
	var ricevuti []string
	srv := ambienteTest(t, func(_ context.Context, args []string) ([]byte, []byte, error) {
		ricevuti = args
		return fixture(t), nil, nil
	})
	out, err := esegui(t, `{"target":"`+srv.URL+`/?token=SEGRETO","severities":["high"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ricevuti, "-target="+srv.URL+"/?token=SEGRETO") {
		t.Errorf("bersaglio passato a nuclei: %v", ricevuti)
	}
	fs, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok || len(fs) != 6 {
		t.Fatalf("findings = %v", out.Data[plugincontract.FindingsPort])
	}
	res := out.Data["result"].(map[string]any)
	if res["reachable"] != true || res["matches"] != 4 || res["skipped_lines"] != 2 {
		t.Errorf("result = %v", res)
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "SEGRETO") {
		t.Errorf("la query del bersaglio e' finita nell'output: %s", b)
	}
	if cves := out.Data["cves"].([]string); len(cves) != 2 {
		t.Errorf("cves = %v", cves)
	}
}

// Una lista vuota vuol dire "controllato, nulla": l'uscita findings c'e'.
func TestExecuteSenzaRiscontri(t *testing.T) {
	srv := ambienteTest(t, func(context.Context, []string) ([]byte, []byte, error) { return nil, nil, nil })
	out, err := esegui(t, `{"target":"`+srv.URL+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	fs, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok || len(fs) != 0 {
		t.Fatalf("findings = %#v", out.Data[plugincontract.FindingsPort])
	}
}

// Un bersaglio che non risponde: nuclei non parte e l'uscita findings manca,
// cosi' i finding del run precedente restano aperti.
func TestExecuteBersaglioIrraggiungibile(t *testing.T) {
	chiamato := false
	ambienteTest(t, func(context.Context, []string) ([]byte, []byte, error) {
		chiamato = true
		return nil, nil, nil
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	indirizzo := l.Addr().String()
	l.Close()

	out, err := esegui(t, `{"target":"http://`+indirizzo+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	if chiamato {
		t.Error("nuclei eseguito su un bersaglio che non risponde")
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Error("uscita findings emessa senza controllo")
	}
	if res := out.Data["result"].(map[string]any); res["reachable"] != false || res["warning"] == "" {
		t.Errorf("result = %v", res)
	}
}

func TestExecuteBersaglioDaMonte(t *testing.T) {
	var ricevuti []string
	srv := ambienteTest(t, func(_ context.Context, args []string) ([]byte, []byte, error) {
		ricevuti = args
		return nil, nil, nil
	})
	in := plugincontract.Input{
		Config: json.RawMessage(`{"target_path":"url"}`),
		Data:   map[string]any{"target": map[string]any{"url": srv.URL}},
	}
	if _, err := (nucleiscan{}).Execute(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ricevuti, "-target="+srv.URL) {
		t.Errorf("args = %v", ricevuti)
	}
}
