package flow

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/policy/nodo"

	"gorm.io/gorm"
)

// TestApprovazionePolicyImpronta: l'approvazione vale per la richiesta di
// policy su cui si è deciso. Un nodo dentro un ciclo riceve alla
// prosecuzione un host diverso (il ciclo riparte da capo e gen@t cambia
// prefisso): la richiesta approvata non lo copre, se ne apre una nuova e il
// nodo aspetta di nuovo. L'impronta cambia con config, bersagli, giro e nodo.
func TestApprovazionePolicyImpronta(t *testing.T) {
	a := nuovoAmbienteAppr(t, reteInterna)
	a.c.elementi = []any{"a"}
	a.c.prefisso = "v1-"
	wf := cicloAppr(t, a, false)
	r, _ := a.s.Run(lanciatoDa("anna@example.com"), wf.ID)
	if r.Status != model.RunWaiting {
		t.Fatalf("run %s", r.Status)
	}
	q := a.richieste(t)[0]
	if q.Iterazione != "0" || !strings.Contains(q.Summary, "v1-a.interno.example") {
		t.Fatalf("richiesta del giro: %+v", q)
	}
	if _, err := a.appr.Decidi(q.ID, "approve", bea, ""); err != nil {
		t.Fatal(err)
	}
	a.c.mu.Lock()
	a.c.prefisso = "v2-"
	a.c.mu.Unlock()
	r = a.prosegui(t, r.ID)
	rs := a.richieste(t)
	if r.Status != model.RunWaiting || len(rs) != 2 || rs[1].Status != model.ApprovalPending || !strings.Contains(rs[1].Summary, "v2-a.interno.example") || a.c.quante("scan@t") != 0 {
		t.Fatalf("bersaglio cambiato: run %s, %d richieste, chiamate %d", r.Status, len(rs), a.c.quante("scan@t"))
	}

	// L'impronta stessa.
	n := model.Node{Model: gorm.Model{ID: 3}, PluginID: "scan@t"}
	man := plugincontract.Manifest{Version: "1.0.0", Effects: []plugincontract.Effect{plugincontract.EffectNetPrivate},
		ConfigSchema: json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"}}}`)}
	base, _ := improntaPolicy(1, n, man, pluginhost.Binario{}, "", json.RawMessage(`{"host":"10.0.0.5","porte":[80]}`), nodo.Raccolta{Bersagli: []string{"10.0.0.5"}}, nil, false, 0, 0)
	uguale, _ := improntaPolicy(1, n, man, pluginhost.Binario{}, "", json.RawMessage(`{ "porte":[80], "host":"10.0.0.5" }`), nodo.Raccolta{Bersagli: []string{"10.0.0.5"}}, map[string]any{"in": "ignorato"}, false, 0, 0)
	if base == "" || base != uguale {
		t.Fatal("stessa config in un'altra forma, stessi bersagli: stessa impronta")
	}
	n4 := n
	n4.ID = 4
	// La scheda del plugin riscritta non cambia l'impronta.
	scheda := man
	scheda.Description, scheda.Details = "altra descrizione", "altri dettagli"
	if h, _ := improntaPolicy(1, n, scheda, pluginhost.Binario{}, "", json.RawMessage(`{"host":"10.0.0.5","porte":[80]}`), nodo.Raccolta{Bersagli: []string{"10.0.0.5"}}, nil, false, 0, 0); h != base {
		t.Error("descrizione e dettagli del plugin cambiano l'impronta")
	}
	conManifest := func(cambia func(m *plugincontract.Manifest)) func() (string, error) {
		return func() (string, error) {
			m := man
			m.Effects = slices.Clone(man.Effects)
			cambia(&m)
			return improntaPolicy(1, n, m, pluginhost.Binario{}, "", json.RawMessage(`{"host":"10.0.0.5","porte":[80]}`), nodo.Raccolta{Bersagli: []string{"10.0.0.5"}}, nil, false, 0, 0)
		}
	}
	conBinario := func(b pluginhost.Binario) func() (string, error) {
		return func() (string, error) {
			return improntaPolicy(1, n, man, b, "", json.RawMessage(`{"host":"10.0.0.5","porte":[80]}`), nodo.Raccolta{Bersagli: []string{"10.0.0.5"}}, nil, false, 0, 0)
		}
	}
	// Il binario installato e le capability concesse: lo stesso binario con
	// le stesse capability, anche in un altro ordine, dà la stessa impronta.
	installato := pluginhost.Binario{Checksum: "aaaa", Capabilities: []string{"CAP_NET_RAW", "CAP_NET_ADMIN"}}
	conCaps, _ := conBinario(installato)()
	if h, _ := conBinario(pluginhost.Binario{Checksum: "aaaa", Capabilities: []string{"CAP_NET_ADMIN", "CAP_NET_RAW"}})(); conCaps == "" || h != conCaps || conCaps == base {
		t.Error("capability in un altro ordine: stessa impronta; con un binario installato: diversa da quella senza")
	}
	if installato.Capabilities[0] != "CAP_NET_RAW" {
		t.Error("l'impronta ha riordinato le capability dell'entry")
	}
	senzaCaps, _ := conBinario(pluginhost.Binario{Checksum: "aaaa"})()
	if senzaCaps == conCaps {
		t.Error("capability tolte: stessa impronta")
	}
	if h, _ := conBinario(pluginhost.Binario{Checksum: "bbbb"})(); h == senzaCaps {
		t.Error("binario reinstallato con la stessa versione e lo stesso manifest: stessa impronta")
	}
	diverse := map[string]func() (string, error){
		"versione del plugin": conManifest(func(m *plugincontract.Manifest) { m.Version = "1.1.0" }),
		"effetti del plugin": conManifest(func(m *plugincontract.Manifest) {
			m.Effects = append(m.Effects, plugincontract.EffectWritesExternal)
		}),
		"raw_network": conManifest(func(m *plugincontract.Manifest) { m.RawNetwork = true }),
		"schema della config": conManifest(func(m *plugincontract.Manifest) {
			m.ConfigSchema = json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"},"script":{"type":"string"}}}`)
		}),
		"config": func() (string, error) {
			return improntaPolicy(1, n, man, pluginhost.Binario{}, "", json.RawMessage(`{"host":"10.0.0.5","porte":[81]}`), nodo.Raccolta{Bersagli: []string{"10.0.0.5"}}, nil, false, 0, 0)
		},
		"bersagli": func() (string, error) {
			return improntaPolicy(1, n, man, pluginhost.Binario{}, "", json.RawMessage(`{"host":"10.0.0.5","porte":[80]}`), nodo.Raccolta{Bersagli: []string{"10.0.0.5", "10.0.0.6"}}, nil, false, 0, 0)
		},
		"giro": func() (string, error) {
			return improntaPolicy(1, n, man, pluginhost.Binario{}, "1", json.RawMessage(`{"host":"10.0.0.5","porte":[80]}`), nodo.Raccolta{Bersagli: []string{"10.0.0.5"}}, nil, false, 0, 0)
		},
		"nodo": func() (string, error) {
			return improntaPolicy(1, n4, man, pluginhost.Binario{}, "", json.RawMessage(`{"host":"10.0.0.5","porte":[80]}`), nodo.Raccolta{Bersagli: []string{"10.0.0.5"}}, nil, false, 0, 0)
		},
		"ingressi di chi scrive fuori": func() (string, error) {
			return improntaPolicy(1, n, man, pluginhost.Binario{}, "", json.RawMessage(`{"host":"10.0.0.5","porte":[80]}`), nodo.Raccolta{Bersagli: []string{"10.0.0.5"}}, map[string]any{"in": "x"}, true, 0, 0)
		},
		"raccolta incompleta": func() (string, error) {
			return improntaPolicy(1, n, man, pluginhost.Binario{}, "", json.RawMessage(`{"host":"10.0.0.5","porte":[80]}`), nodo.Raccolta{Bersagli: []string{"10.0.0.5"}, ForseAltri: true}, nil, false, 0, 0)
		}, "binario reinstallato con la stessa versione": conBinario(pluginhost.Binario{Checksum: "bbbb"}),
		"capability concessa nell'attesa": conBinario(pluginhost.Binario{Checksum: "aaaa", Capabilities: []string{"CAP_NET_RAW"}}),
	}
	for nome, f := range diverse {
		if h, err := f(); err != nil || h == base {
			t.Errorf("%s: impronta uguale (%v)", nome, err)
		}
	}
}
