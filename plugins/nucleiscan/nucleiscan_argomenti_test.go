package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestArgomenti(t *testing.T) {
	b, _ := Bersaglio("https://app.example.com")
	imp, _ := Valida(config{
		Tags: []string{"cve"}, ExcludeTags: []string{"wordpress"}, Severities: []string{"high", "critical"},
		TemplateIDs: []string{"CVE-2021-41773"}, ExcludeIDs: []string{"tech-detect"},
		Templates: []string{"http/cves/2021"}, RateLimit: 20,
	})
	args := Argomenti(imp, b, false)
	for _, atteso := range []string{
		"-target=https://app.example.com", "-templates=" + dirTemplate + "/http/cves/2021",
		"-jsonl", "-silent", "-no-color", "-no-interactsh", "-disable-update-check", "-omit-raw",
		"-exclude-type=code,headless,javascript,file", "-tags=cve", "-severity=high,critical",
		"-template-id=CVE-2021-41773", "-exclude-id=tech-detect", "-rate-limit=20",
		"-concurrency=10", "-timeout=10", "-retries=1", "-disable-redirects",
	} {
		if !slices.Contains(args, atteso) {
			t.Errorf("manca %q in %v", atteso, args)
		}
	}
	var etags string
	for _, a := range args {
		if strings.HasPrefix(a, "-exclude-tags=") {
			etags = a
		}
	}
	for _, tag := range []string{"fuzz", "code", "headless", "dos", "intrusive", "default-login", "brute-force", "oast", "wordpress"} {
		if !strings.Contains(etags, tag) {
			t.Errorf("%q non escluso: %s", tag, etags)
		}
	}
	// Nessun argomento posizionale e nessun valore separato dalla sua
	// opzione: ogni elemento e' un'opzione.
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			t.Errorf("argomento posizionale: %q", a)
		}
	}
	if slices.Contains(args, "-restrict-local-network-access") {
		t.Error("-restrict-local-network-access senza blocco stretto")
	}

	imp, _ = Valida(config{FollowRedirects: true})
	args = Argomenti(imp, b, true)
	if slices.Contains(args, "-disable-redirects") || !slices.Contains(args, "-restrict-local-network-access") {
		t.Errorf("redirect e blocco stretto: %v", args)
	}
	if !slices.Contains(args, "-templates="+dirTemplate) {
		t.Errorf("senza templates si usa tutta la directory: %v", args)
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-tags=") || strings.HasPrefix(a, "-severity=") {
			t.Errorf("opzione non richiesta: %q", a)
		}
	}
}

// Con gli ambiti in applica follow_redirects non vale: un host in ambito
// non deve poter rimandare nuclei altrove. In registra, o senza ambiti, la
// config resta quella chiesta.
func TestRedirectNegatiInApplica(t *testing.T) {
	b, _ := Bersaglio("https://app.example.com")
	for _, c := range []struct {
		scope  *plugincontract.NetScope
		segui  bool
		negati bool
	}{
		{nil, true, false},
		{&plugincontract.NetScope{Mode: "registra"}, true, false},
		{&plugincontract.NetScope{Mode: "applica", Targets: []string{"app.example.com"}}, true, true},
		// Una modalita' sconosciuta vale applica, come in netguard.
		{&plugincontract.NetScope{Mode: "boh"}, true, true},
		{&plugincontract.NetScope{Mode: "applica"}, false, false},
	} {
		imp, _ := Valida(config{FollowRedirects: c.segui})
		nota := redirectNegati(&imp, c.scope)
		if (nota != "") != c.negati {
			t.Errorf("%+v: nota %q", c.scope, nota)
		}
		args := Argomenti(imp, b, false)
		if want := !c.segui || c.negati; slices.Contains(args, "-disable-redirects") != want {
			t.Errorf("%+v segui=%v: -disable-redirects atteso %v in %v", c.scope, c.segui, want, args)
		}
	}
}

func TestExecuteRedirectNegatiInApplica(t *testing.T) {
	var ricevuti []string
	srv := ambienteTest(t, func(_ context.Context, args []string) ([]byte, []byte, error) {
		ricevuti = args
		return nil, nil, nil
	})
	cfg := json.RawMessage(`{"target":"` + srv.URL + `","follow_redirects":true}`)
	out, err := nucleiscan{}.Execute(context.Background(), plugincontract.Input{Config: cfg, NetScope: &plugincontract.NetScope{Mode: "applica", Targets: []string{"127.0.0.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	res := out.Data["result"].(map[string]any)
	if !slices.Contains(ricevuti, "-disable-redirects") || res["follow_redirects"] != false || res["follow_redirects_note"] == nil {
		t.Fatalf("applica: args %v, result %v", ricevuti, res)
	}
	ricevuti = nil
	out, err = nucleiscan{}.Execute(context.Background(), plugincontract.Input{Config: cfg, NetScope: &plugincontract.NetScope{Mode: "registra", Targets: []string{"127.0.0.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	res = out.Data["result"].(map[string]any)
	if slices.Contains(ricevuti, "-disable-redirects") || res["follow_redirects"] != true || res["follow_redirects_note"] != nil {
		t.Fatalf("registra: args %v, result %v", ricevuti, res)
	}
}
