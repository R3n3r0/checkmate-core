package flow

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/policy"
)

// fonteFissa è una policy.Fonte con regole date.
type fonteFissa struct{ i *policy.Insieme }

func (f fonteFissa) Insieme(func(string) string) *policy.Insieme { return f.i }

// TestIngressiDiChiScriveFuori: i bersagli degli ingressi non si leggono
// per un plugin writes:external (un ticket riceve i finding da inoltrare, e
// si collega al base_url della config, che si controlla); per uno scanner
// sì.
func TestIngressiDiChiScriveFuori(t *testing.T) {
	s, _, _ := servizioStato(t)
	m, err := policy.ParseModello("ok.example.com", policy.OpzioniPerimetro)
	if err != nil {
		t.Fatal(err)
	}
	s.UsaPolicy(fonteFissa{policy.Nuovo(policy.Regola{ID: "db:1", Team: "rosso", Origine: policy.OrigineDB, Esito: policy.EsitoConsenti, Bersagli: []policy.Modello{m}}).
		ConModalita(map[string]policy.Modalita{"rosso": policy.ModalitaRegistra})})
	team := "rosso"
	wf, err := s.Create(&dto.WorkflowCreateRequest{Name: "ticket", Team: &team,
		Nodes: []dto.NodeCreateDTO{
			{Key: "s", Name: "s", PluginID: "sorgente@so"},
			{Key: "t", Name: "t", PluginID: "ticket@so", Config: json.RawMessage(`{"base_url":"https://ok.example.com/jira"}`)},
			{Key: "c", Name: "c", PluginID: "cieco@so"},
		},
		Edges: []dto.EdgeCreateDTO{{FromKey: "s", FromPort: "out", ToKey: "t", ToPort: "in"}, {FromKey: "s", FromPort: "out", ToKey: "c", ToPort: "in"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Run(context.Background(), wf.ID)
	if err != nil {
		t.Fatal(err)
	}
	dec := func(id uint) *dto.PolicyDecision {
		nr := esitoNodo(t, r, id)
		if nr.Policy == nil {
			t.Fatalf("nodo %d senza decisione: %+v", id, nr)
		}
		return nr.Policy
	}
	if d := dec(wf.Nodes[1].ID); d.SoloRegistra || d.Motivo != "1 bersaglio negli ambiti autorizzati" {
		t.Errorf("ticket: %+v", d)
	}
	if d := dec(wf.Nodes[2].ID); !d.SoloRegistra || !strings.Contains(d.Motivo, "10.0.0.5") {
		t.Errorf("scanner: %+v", d)
	}
}

// TestAmbitiANetguardNelNodo (passo 6b): un nodo consentito con il controllo
// acceso riceve gli ambiti per netguard (Input.NetScope) con la modalità
// del team; senza controllo no.
// Un plugin raw_network fuori ambito e uno che non applica gli ambiti (un
// .so) in applica non partono, con la regola bersagli:fuori-da-netguard.
func TestAmbitiANetguardNelNodo(t *testing.T) {
	s, c, _ := servizioStato(t)
	m, err := policy.ParseModello("ok.example.com", policy.OpzioniPerimetro)
	if err != nil {
		t.Fatal(err)
	}
	modi := map[string]policy.Modalita{"rosso": policy.ModalitaApplica, "blu": policy.ModalitaRegistra}
	s.UsaPolicy(fonteFissa{policy.Nuovo(policy.Regola{ID: "db:1", Team: "*", Origine: policy.OrigineDB, Esito: policy.EsitoConsenti, Bersagli: []policy.Modello{m}}).ConModalita(modi)})
	lancia := func(team, plugin, host string) dto.NodeRunResponse {
		t.Helper()
		wf, err := s.Create(&dto.WorkflowCreateRequest{Name: "ng-" + team + "-" + plugin, Team: &team,
			Nodes: []dto.NodeCreateDTO{{Key: "n", Name: "n", PluginID: plugin, Config: json.RawMessage(`{"host":"` + host + `"}`)}}})
		if err != nil {
			t.Fatal(err)
		}
		r, err := s.Run(context.Background(), wf.ID)
		if err != nil {
			t.Fatal(err)
		}
		return esitoNodo(t, r, wf.Nodes[0].ID)
	}
	ultimo := func(plugin string) *plugincontract.NetScope {
		c.mu.Lock()
		defer c.mu.Unlock()
		v := c.visti[plugin]
		return v[len(v)-1].NetScope
	}
	nr := lancia("rosso", "schema@so", "ok.example.com")
	if nr.Status != model.RunSuccess || nr.Policy.Netguard != "applica" {
		t.Fatalf("applica: %+v %+v", nr, nr.Policy)
	}
	if got := ultimo("schema@so"); got == nil || got.Mode != "applica" || !slices.Equal(got.Targets, []string{"ok.example.com"}) {
		t.Fatalf("ambiti al plugin in applica: %+v", got)
	}
	if nr = lancia("blu", "schema@so", "fuori.example.com"); nr.Status != model.RunSuccess || !nr.Policy.SoloRegistra || nr.Policy.Netguard != "registra" {
		t.Fatalf("registra: %+v", nr.Policy)
	}
	if got := ultimo("schema@so"); got == nil || got.Mode != "registra" {
		t.Fatalf("ambiti al plugin in registra: %+v", got)
	}
	if nr = lancia("verde", "schema@so", "fuori.example.com"); nr.Status != model.RunSuccess || nr.Policy.Netguard != "" || ultimo("schema@so") != nil {
		t.Fatalf("off: %+v %+v", nr.Policy, ultimo("schema@so"))
	}

	// raw_network: pulito parte, fuori no.
	if nr = lancia("rosso", "grezzo@so", "ok.example.com"); nr.Status != model.RunSuccess {
		t.Fatalf("raw pulito: %+v", nr)
	}
	nr = lancia("rosso", "grezzo@so", "fuori.example.com")
	if nr.Status != model.RunFailed || nr.Policy.Regola != policy.RegolaFuoriDaNetguard || !strings.Contains(nr.Error, "raw_network") {
		t.Fatalf("raw fuori: %+v %+v", nr, nr.Policy)
	}
	// Un plugin che non applica gli ambiti: in applica no, in registra sì.
	nr = lancia("rosso", "nativo@so", "ok.example.com")
	if nr.Status != model.RunFailed || nr.Policy.Regola != policy.RegolaFuoriDaNetguard {
		t.Fatalf(".so in applica: %+v %+v", nr, nr.Policy)
	}
	if nr = lancia("blu", "nativo@so", "ok.example.com"); nr.Status != model.RunSuccess || !nr.Policy.SoloRegistra {
		t.Fatalf(".so in registra: %+v", nr.Policy)
	}
}
