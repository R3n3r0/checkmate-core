package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// risolutoreFinto risponde da una tabella: nessuna query DNS vera.
type risolutoreFinto struct {
	tabella map[string]Risoluzione
	errori  map[string]error
	mu      sync.Mutex
	chiesti []string
}

func (r *risolutoreFinto) Risolvi(_ context.Context, nome string) (Risoluzione, error) {
	r.mu.Lock()
	r.chiesti = append(r.chiesti, nome)
	r.mu.Unlock()
	if err := r.errori[nome]; err != nil {
		return Risoluzione{}, err
	}
	return r.tabella[nome], nil
}

// installa sostituisce risolutore, resolv.conf e porta HTTP per un test.
func installa(t *testing.T, r Risolutore, srv *httptest.Server) {
	t.Helper()
	vecchio, vecchioConf, vecchiaPorta := nuovoRisolutore, percorsoResolvConf, portaHTTP
	nuovoRisolutore = func(string, time.Duration) Risolutore { return r }
	conf := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(conf, []byte("nameserver 192.0.2.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	percorsoResolvConf = conf
	if srv != nil {
		u, _ := url.Parse(srv.URL)
		portaHTTP = map[string]string{"http": u.Port(), "https": u.Port()}
	}
	t.Cleanup(func() { nuovoRisolutore, percorsoResolvConf, portaHTTP = vecchio, vecchioConf, vecchiaPorta })
}

// servizi e' un server finto che risponde in base all'Host, come i provider.
func servizi(t *testing.T, conteggio *int) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		*conteggio++
		mu.Unlock()
		if r.Method != http.MethodGet || r.URL.Path != "/" {
			t.Errorf("richiesta inattesa: %s %s", r.Method, r.URL.Path)
		}
		switch r.Host {
		case "shop.example.com":
			_, _ = w.Write([]byte("<html><body>Sorry, this shop is currently unavailable.</body></html>"))
		case "pages.example.com":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<h1>404</h1><p>There isn't a GitHub Pages site here.</p>"))
		case "pages200.example.com":
			// La firma con lo status sbagliato non conta.
			_, _ = w.Write([]byte("There isn't a GitHub Pages site here."))
		default:
			_, _ = w.Write([]byte("<html><body>sito vero</body></html>"))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func tabellaTipo() map[string]Risoluzione {
	lo := []string{"127.0.0.1"}
	return map[string]Risoluzione{
		"shop.example.com":     {Catena: []string{"example.myshopify.com", "shops.myshopify.com"}, Indirizzi: lo},
		"pages.example.com":    {Catena: []string{"org.github.io"}, Indirizzi: lo},
		"pages200.example.com": {Catena: []string{"org.github.io"}, Indirizzi: lo},
		"docs.example.com":     {Catena: []string{"org2.github.io"}, Indirizzi: lo},
		"app.example.com":      {Catena: []string{"vecchia.azurewebsites.net"}, NXDomain: true},
		"tm.example.com":       {Catena: []string{"x.trafficmanager.net"}, NXDomain: true},
		"old.example.com":      {Catena: []string{"cdn.example-provider.net", "edge.example-provider.net"}, NXDomain: true},
		"bucket.example.com":   {Catena: []string{"b.s3-website-eu-west-1.amazonaws.com"}, NXDomain: true},
		"www.example.com":      {Indirizzi: lo},
		"nx.example.com":       {NXDomain: true},
		"api.example.com":      {Catena: []string{"lb.example.net"}, Indirizzi: lo},
	}
}

func prova(ctx context.Context, cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	var raw json.RawMessage
	if cfg != nil {
		raw, _ = json.Marshal(cfg)
	}
	return subtakeover{}.Execute(ctx, plugincontract.Input{Config: raw, Data: dati})
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := prova(context.Background(), cfg, dati)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var back plugincontract.Output
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	return back
}

func perAsset(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok {
		t.Fatalf("manca l'uscita findings: %v", out.Data["result"])
	}
	m := map[string]map[string]any{}
	for _, v := range lista {
		f := v.(map[string]any)
		if f["kind"] != kindTakeover {
			t.Errorf("kind = %v", f["kind"])
		}
		m[f["asset"].(string)] = f
	}
	return m
}

func tuttiINomi() []string {
	var out []string
	for n := range tabellaTipo() {
		out = append(out, n)
	}
	return out
}
