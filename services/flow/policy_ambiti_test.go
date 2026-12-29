package flow

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/policy/nodo"
	"go-va-continous-scanner/services/runctx"

	"gorm.io/gorm"
)

// regoleDiProva: il team rosso in applica, il team blu in registra, con
// ambiti ok.example.com, *.example.com e 10.1.0.0/24 per rosso.
func regoleDiProva(t *testing.T) *policy.Insieme {
	t.Helper()
	r := policy.Regola{ID: "db:1", Team: "rosso", Origine: policy.OrigineDB, Esito: policy.EsitoConsenti}
	for _, v := range []string{"ok.example.com", "*.example.com", "10.1.0.0/24"} {
		m, err := policy.ParseModello(v, policy.OpzioniPerimetro)
		if err != nil {
			t.Fatal(err)
		}
		r.Bersagli = append(r.Bersagli, m)
	}
	return policy.Nuovo(r).ConModalita(map[string]policy.Modalita{"rosso": policy.ModalitaApplica, "blu": policy.ModalitaRegistra})
}

// contestoDi è il contesto di un run del workflow team lanciato da s.
func contestoDi(team string, s policy.Soggetto) context.Context {
	run := runctx.Nuovo(7, 1, nil)
	run.Team = team
	run.Lancio = runctx.Lancio{Soggetto: s, Origine: policy.OrigineManuale}
	return runctx.ConRun(context.Background(), run)
}

// Caso 4 della review: l'hook legge gli ingressi con il campo del
// host_path del nodo e senza badare alle maiuscole; un valore ambiguo o un
// numero nega in applica. Prima HostDegliIngressi guardava solo CampiDato
// con confronto esatto, e questi nodi partivano.
func TestIngressiDelNodoInApplica(t *testing.T) {
	regole := regoleDiProva(t)
	ctx := contestoDi("rosso", policy.Soggetto{Tipo: policy.SoggettoPersona, Team: "rosso", PerTeam: true})
	m := plugincontract.Manifest{Effects: []plugincontract.Effect{plugincontract.EffectNetPrivate}}
	n := model.Node{Model: gorm.Model{ID: 1}, PluginID: "nmap-scan@subprocess"}
	casi := []struct {
		data   map[string]any
		config string
		motivo string
	}{
		{map[string]any{"host": map[string]any{"addr": "evil.com"}}, `{"host_path":"addr"}`, "evil.com"},
		{map[string]any{"host": map[string]any{"Host": "evil.com"}}, `{}`, "evil.com"},
		{map[string]any{"url": map[string]any{"url": "http://evil.com"}}, `{}`, "evil.com"},
		{map[string]any{"host": "ok.example.com/16"}, `{}`, `"ok.example.com/16" (host)`},
		{map[string]any{"host": []any{map[string]any{"ip": float64(167772161)}}}, `{}`, "un numero (ip)"},
	}
	for _, c := range casi {
		valori, inc := nodo.ValoriDegliIngressi(c.data, json.RawMessage(c.config))
		d, _ := decidiNodo(ctx, regole, time.Time{}, 1, n, pluginhost.Entry{Manifest: m}, json.RawMessage(c.config), valori, inc)
		if d.Esito != policy.EsitoNega || d.Regola != "bersagli:rosso" || !strings.Contains(d.Motivo, c.motivo) {
			t.Errorf("%v: %+v", c.data, d)
		}
	}
	valori, inc := nodo.ValoriDegliIngressi(map[string]any{"host": map[string]any{"addr": "a.example.com"}}, json.RawMessage(`{"host_path":"addr"}`))
	if d, _ := decidiNodo(ctx, regole, time.Time{}, 1, n, pluginhost.Entry{Manifest: m}, json.RawMessage(`{"host_path":"addr"}`), valori, inc); d.Esito != policy.EsitoConsenti {
		t.Fatalf("dentro gli ambiti: %+v", d)
	}
}

// Caso 6 della review: un workflow comune (team "") lanciato da chi lavora
// per team con una config libera si controlla con gli ambiti dei suoi team;
// lanciato da un admin o da un trigger resta fuori.
func TestComuneLanciatoDaUnTeam(t *testing.T) {
	regole := regoleDiProva(t)
	m := plugincontract.Manifest{Effects: []plugincontract.Effect{plugincontract.EffectNetPrivate}}
	n := model.Node{Model: gorm.Model{ID: 1}, PluginID: "nmap-scan@subprocess"}
	config := json.RawMessage(`{"host":"evil.com"}`)

	d, _ := decidiNodo(contestoDi("", policy.Soggetto{Tipo: policy.SoggettoPersona, Nome: "anna", Team: "rosso", PerTeam: true}), regole, time.Time{}, 1, n, pluginhost.Entry{Manifest: m}, config, nil, false)
	if d.Esito != policy.EsitoNega || d.Regola != "bersagli:lancio:rosso" {
		t.Fatalf("persona del team rosso: %+v", d)
	}
	d, _ = decidiNodo(contestoDi("", policy.Soggetto{Tipo: policy.SoggettoAPIKey, Team: "blu,rosso", PerTeam: true}), regole, time.Time{}, 1, n, pluginhost.Entry{Manifest: m}, json.RawMessage(`{"host":"ok.example.com"}`), nil, false)
	if d.Esito != policy.EsitoConsenti || d.Regola != "bersagli:lancio:blu,rosso" {
		t.Fatalf("apikey dentro gli ambiti: %+v", d)
	}
	for _, s := range []policy.Soggetto{{Tipo: policy.SoggettoPersona, Ruolo: "admin"}, soggettoTrigger(4)} {
		if d, _ = decidiNodo(contestoDi("", s), regole, time.Time{}, 1, n, pluginhost.Entry{Manifest: m}, config, nil, false); d.Regola != policy.RegolaCompatibilita {
			t.Fatalf("%+v: %+v", s, d)
		}
	}
}
