package pluginhost

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// runnerSenzaAmbiti è un runner che dice di non applicare gli ambiti, come
// un .so.
type runnerSenzaAmbiti struct {
	proxyRunner
	applica  bool
	chiamate *int
}

func (r runnerSenzaAmbiti) ApplicaAmbiti() bool { return r.applica }
func (r runnerSenzaAmbiti) Execute(context.Context, plugincontract.Input) (plugincontract.Output, error) {
	*r.chiamate++
	return plugincontract.Output{}, nil
}

// Con un ambito in applica il registry non esegue un runner che non lo
// applica; in registra sì. L'entry lo dice alla policy (SenzaAmbiti).
func TestRegistryRifiutaChiNonApplicaAmbiti(t *testing.T) {
	for _, applica := range []bool{false, true} {
		n := 0
		r := NewRegistry()
		run := runnerSenzaAmbiti{proxyRunner: proxyRunner{m: plugincontract.Manifest{Name: "so-finto"}}, applica: applica, chiamate: &n}
		e, err := r.Register(run)
		if err != nil {
			t.Fatal(err)
		}
		if e.SenzaAmbiti == applica {
			t.Fatalf("applica=%v: SenzaAmbiti=%v", applica, e.SenzaAmbiti)
		}
		_, err = r.Execute(context.Background(), e.ID, plugincontract.Input{NetScope: &plugincontract.NetScope{Mode: "applica"}})
		if applica && err != nil || !applica && (err == nil || !strings.Contains(err.Error(), "non applica gli ambiti autorizzati")) {
			t.Fatalf("applica=%v: %v", applica, err)
		}
		if _, err := r.Execute(context.Background(), e.ID, plugincontract.Input{NetScope: &plugincontract.NetScope{Mode: "registra"}}); err != nil {
			t.Fatalf("registra: %v", err)
		}
		if _, err := r.Execute(context.Background(), e.ID, plugincontract.Input{}); err != nil {
			t.Fatalf("senza ambiti: %v", err)
		}
		if want := map[bool]int{false: 2, true: 3}[applica]; n != want {
			t.Fatalf("applica=%v: %d chiamate, attese %d", applica, n, want)
		}
	}
	// Un runner che non lo dice (i nodi integrati, i finti) si considera
	// capace.
	if senzaAmbitiDi(proxyRunner{}) {
		t.Fatal("un runner senza ApplicaAmbiti non è SenzaAmbiti")
	}
	if !senzaAmbitiDi(&SoRunner{}) {
		t.Fatal("un .so non applica gli ambiti")
	}
}

// Un plugin che chiede il proxy netguard, con il proxy spento
// (PLUGIN_NETGUARD_PROXY=0), lancia strumenti che escono senza ambiti: in
// applica il registry non lo esegue, in registra sì, e l'entry lo dice alla
// policy (SenzaAmbiti). Chi dichiara anche RawNetwork resta alla policy.
func TestRegistryProxySpentoInApplica(t *testing.T) {
	t.Setenv(envProxyNetguard, "0")
	for _, c := range []struct {
		nome   string
		m      plugincontract.Manifest
		negato bool
	}{
		{"con-proxy", plugincontract.Manifest{Name: "con-proxy", NetguardProxy: true}, true},
		{"con-proxy-raw", plugincontract.Manifest{Name: "con-proxy-raw", NetguardProxy: true, RawNetwork: true}, false},
		{"senza-proxy", plugincontract.Manifest{Name: "senza-proxy"}, false},
	} {
		r := NewRegistry()
		run := proxyRunner{m: c.m, visto: make(chan string, 4)}
		e, err := r.Register(run)
		if err != nil {
			t.Fatal(err)
		}
		if e.SenzaAmbiti != c.negato {
			t.Fatalf("%s: SenzaAmbiti=%v", c.nome, e.SenzaAmbiti)
		}
		_, err = r.Execute(context.Background(), e.ID, plugincontract.Input{NetScope: &plugincontract.NetScope{Mode: "applica", Targets: []string{"ok.example.com"}}})
		if c.negato != (err != nil) || err != nil && !strings.Contains(err.Error(), "proxy netguard") {
			t.Fatalf("%s applica: %v", c.nome, err)
		}
		if !c.negato {
			<-run.visto
		}
		for _, in := range []plugincontract.Input{{NetScope: &plugincontract.NetScope{Mode: "registra", Targets: []string{"ok.example.com"}}}, {}} {
			if _, err := r.Execute(context.Background(), e.ID, in); err != nil {
				t.Fatalf("%s %+v: %v", c.nome, in.NetScope, err)
			}
			if got := <-run.visto; got != "" {
				t.Fatalf("%s: proxy %q con il proxy spento", c.nome, got)
			}
		}
	}
	// Con il proxy acceso niente cambia.
	t.Setenv(envProxyNetguard, "")
	if senzaProxyNetguard(plugincontract.Manifest{NetguardProxy: true}) {
		t.Fatal("proxy acceso: il plugin applica gli ambiti")
	}
}

// Il proxy netguard dell'esecuzione riceve gli ambiti di Input.NetScope.
func TestRegistryProxyConAmbiti(t *testing.T) {
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "")
	t.Setenv(envProxyNetguard, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()
	r := NewRegistry()
	run := proxyRunner{m: plugincontract.Manifest{Name: "con-proxy", NetguardProxy: true}, url: srv.URL, visto: make(chan string, 4)}
	e, err := r.Register(run)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		scope *plugincontract.NetScope
		ok    int
	}{
		{nil, http.StatusOK},
		{&plugincontract.NetScope{Mode: "applica", Targets: []string{"10.1.0.0/16"}}, http.StatusForbidden},
		{&plugincontract.NetScope{Mode: "registra", Targets: []string{"10.1.0.0/16"}}, http.StatusOK},
		{&plugincontract.NetScope{Mode: "applica", Targets: []string{"127.0.0.1"}}, http.StatusOK},
	} {
		out, err := r.Execute(context.Background(), e.ID, plugincontract.Input{NetScope: c.scope})
		if err != nil {
			t.Fatal(err)
		}
		<-run.visto
		if out.Data["ok"] != c.ok || out.Data["ko"] != http.StatusForbidden {
			t.Fatalf("scope %+v: esiti %v, attesi %d e 403 verso i metadata", c.scope, out.Data, c.ok)
		}
	}
}
