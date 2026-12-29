package exposuregraph

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
)

func TestErrori(t *testing.T) {
	e := nuovo(&sorgenteFinta{err: errors.New("database is locked: /var/lib/x.db")}, &relazioniFinte{})
	_, err := e.Execute(context.Background(), ID, plugincontract.Input{})
	if !errors.Is(err, errLettura) || strings.Contains(err.Error(), "locked") {
		t.Fatalf("errore della sorgente: %v", err)
	}
	e = nuovo(&sorgenteFinta{}, &relazioniFinte{err: errors.New("x")})
	if _, err := e.Execute(context.Background(), ID, plugincontract.Input{}); !errors.Is(err, errLettura) {
		t.Fatalf("errore delle relazioni: %v", err)
	}
	e = nuovo(&sorgenteFinta{errMeta: errors.New("x")}, &relazioniFinte{})
	if _, err := e.Execute(context.Background(), ID, plugincontract.Input{}); !errors.Is(err, errLettura) {
		t.Fatalf("errore dei metadati: %v", err)
	}
	e = New(&registroFinto{})
	if _, err := e.Execute(context.Background(), ID, plugincontract.Input{}); err == nil {
		t.Fatal("senza storico il nodo deve fallire")
	}
	e = nuovo(&sorgenteFinta{}, nil)
	if _, err := e.Execute(context.Background(), ID, plugincontract.Input{Config: json.RawMessage(`{"source":"run"}`)}); err == nil || !strings.Contains(err.Error(), "senza ingressi") {
		t.Fatalf("source run senza ingressi: %v", err)
	}
	ctx, annulla := context.WithCancel(context.Background())
	annulla()
	if _, err := nuovo(&sorgenteFinta{}, &relazioniFinte{}).Execute(ctx, ID, plugincontract.Input{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("contesto annullato: %v", err)
	}
}

func TestConfigNonValida(t *testing.T) {
	for _, cfg := range []string{
		`{"sorgente":"run"}`,
		`{"source":"db"}`,
		`{"max_depth":7}`,
		`{"max_paths":0,"max_depth":-1}`,
		`{"max_findings":50001}`,
		`{"timeout_seconds":600}`,
		`{"pivot_severity":"info"}`,
		`{"workflow_ids":[0]}`,
		`{"source":"run","workflow_ids":[1]}`,
		`{"source":"history","expected_inputs":1}`,
		`{"expected_inputs":3}`,
		`{"entry_kinds":["Internet Exposure"]}`,
		`{"entry_tags":["tag con spazi"]}`,
		`{"target_criticality":"altissima"}`,
		`{"target_kinds":["internet"]}`,
		`{"target_hosts":["a\nb"]}`,
		`{"zones":"[{\"name\":\"dmz\",\"cidrs\":[\"10.0.0.0/33\"]}]"}`,
		`{"zones":"[{\"name\":\"dmz\",\"cidrs\":[]}]"}`,
		`{"zones":"[{\"name\":\"a\",\"cidrs\":[\"10.0.0.0/8\"]},{\"name\":\"A\",\"cidrs\":[\"10.0.0.0/8\"]}]"}`,
		`{"zones":"[{\"name\":\"a\",\"cidrs\":[\"10.0.0.0/8\"],\"extra\":1}]"}`,
		`{"zones":"[{\"name\":\"spazio non ammesso\",\"cidrs\":[\"10.0.0.0/8\"]}]"}`,
	} {
		if _, err := parseConfig(json.RawMessage(cfg)); err == nil {
			t.Errorf("%s: accettata", cfg)
		}
	}
	troppi := `{"entry_hosts":[` + strings.TrimSuffix(strings.Repeat(`"h",`, MaxVoci+1), ",") + `]}`
	if _, err := parseConfig(json.RawMessage(troppi)); err == nil {
		t.Error("entry_hosts oltre il tetto accettata")
	}
	imp, err := parseConfig(nil)
	if err != nil || !imp.storico || !imp.run || imp.profondita != DefaultMaxDepth || imp.sogliaPivot != plugincontract.SeverityHigh ||
		!imp.kindEntry["internet-exposure"] || !imp.tagBersaglio["crown-jewel"] || !imp.ipPubblici || imp.critBersaglio != 4 {
		t.Fatalf("default: %+v %v", imp, err)
	}
	imp, err = parseConfig(json.RawMessage(`{"target_criticality":"none","entry_tags":[],"public_ips_are_entries":false,"target_hosts":["https://Shop.Example.com/x"]}`))
	if err != nil || imp.critBersaglio != 0 || len(imp.tagEntry) != 0 || imp.ipPubblici || !imp.hostBersaglio["shop.example.com"] {
		t.Fatalf("liste esplicite: %+v %v", imp, err)
	}
}

func TestIPPubblico(t *testing.T) {
	for ip, atteso := range map[string]bool{
		"203.0.113.10": true, "8.8.8.8": true, "2001:4860::8888": true,
		"10.0.0.1": false, "192.168.1.1": false, "127.0.0.1": false, "100.64.1.1": false,
		"169.254.1.1": false, "fd00::1": false, "::ffff:10.0.0.1": false, "web.example.com": false,
	} {
		if ipPubblico(ip) != atteso {
			t.Errorf("%s: atteso %v", ip, atteso)
		}
	}
}

func TestDecoratore(t *testing.T) {
	inner := &registroFinto{}
	e := New(inner)
	if _, err := e.Execute(context.Background(), "altro@subprocess", plugincontract.Input{}); err != nil || len(inner.chiamate) != 1 {
		t.Fatalf("delega: %v %v", err, inner.chiamate)
	}
	if m, ok := e.ManifestOf(ID); !ok || m.Name != Nome || m.UI.Type != "graph" {
		t.Fatalf("manifest: %+v", m)
	}
	if _, ok := e.ManifestOf("altro@subprocess"); !ok {
		t.Fatal("manifest del registry")
	}
	if en, ok := e.Get(ID); !ok || en.Runtime != RuntimeBuiltin {
		t.Fatalf("entry: %+v", en)
	}
	l := e.List()
	if len(l) != 3 || l[0].ID != "altro@subprocess" || l[1].ID != ID {
		t.Fatalf("elenco: %+v", l)
	}
	if e.ChiamateParallele(ID) != 2 || e.ChiamateParallele("altro@subprocess") != 1 {
		t.Fatal("concorrenza")
	}
	if e.ValidaConfig(ID, json.RawMessage(`{"max_depth":9}`)) == nil || e.ValidaConfig("altro@subprocess", json.RawMessage(`{"x":1}`)) != nil {
		t.Fatal("validazione")
	}
	var schema map[string]any
	if err := json.Unmarshal(Manifest().ConfigSchema, &schema); err != nil {
		t.Fatalf("schema: %v", err)
	}
}

func TestEsempiManifest(t *testing.T) {
	examplekit.Verifica(t, Manifest(), func(raw json.RawMessage) error {
		var c Config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, err := parseConfig(raw)
		return err
	})
}
