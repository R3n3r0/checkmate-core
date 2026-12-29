package flow

import (
	"context"
	"encoding/json"
	"go-va-continous-scanner/services/identita"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// Problema 3 della review: un workflow comune lanciato da chi lavora per il
// team rosso (in applica) si ferma a un'approvazione; la prosecuzione parte
// con un contesto senza segno (come services/approvals) e ritrova il lancio
// salvato nel run: il nodo dopo il gate fuori dagli ambiti del team non
// parte, quello dentro riceve gli ambiti per netguard. Prima la
// prosecuzione non sapeva più chi aveva lanciato il run, e i due nodi
// partivano in compatibilità senza controllo.
func TestLancioDopoLApprovazione(t *testing.T) {
	s, c, db := servizioStato(t)
	m, err := policy.ParseModello("ok.example.com", policy.OpzioniPerimetro)
	if err != nil {
		t.Fatal(err)
	}
	s.UsaPolicy(fonteFissa{policy.Nuovo(policy.Regola{ID: "db:1", Team: "rosso", Origine: policy.OrigineDB, Esito: policy.EsitoConsenti, Bersagli: []policy.Modello{m}}).
		ConModalita(map[string]policy.Modalita{"rosso": policy.ModalitaApplica})})
	wf, err := s.Create(&dto.WorkflowCreateRequest{Name: "comune-gate",
		Nodes: []dto.NodeCreateDTO{
			{Key: "g", Name: "g", PluginID: "gate@so"},
			{Key: "dentro", Name: "dentro", PluginID: "schema@so", Config: json.RawMessage(`{"host":"ok.example.com"}`)},
			{Key: "fuori", Name: "fuori", PluginID: "grezzo@so", Config: json.RawMessage(`{"host":"evil.com"}`)},
		},
		Edges: []dto.EdgeCreateDTO{{FromKey: "g", FromPort: "approved", ToKey: "dentro", ToPort: "in"}, {FromKey: "g", FromPort: "approved", ToKey: "fuori", ToPort: "in"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	anna := runctx.Lancio{Soggetto: policy.Soggetto{Tipo: policy.SoggettoPersona, Nome: "anna", Team: "rosso", PerTeam: true}, Origine: policy.OrigineManuale,
		Richiedenti: []identita.Identita{identita.DiPersona("sub;anna=1", "anna@example.com")}}
	r, err := s.Run(runctx.ConLancio(context.Background(), anna), wf.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != model.RunWaiting {
		t.Fatalf("il run doveva fermarsi al gate: %s", r.Status)
	}
	var salvato model.WorkflowRun
	if err := db.First(&salvato, r.ID).Error; err != nil {
		t.Fatal(err)
	}
	if l, ok := leggiLancio(salvato.Lancio); !ok || !reflect.DeepEqual(l, anna) {
		t.Fatalf("lancio salvato %q: %+v", salvato.Lancio, l)
	}

	c.mu.Lock()
	c.approvato = true
	c.mu.Unlock()
	r, err = s.Prosegui(context.Background(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	nr := esitoNodo(t, r, wf.Nodes[2].ID)
	if nr.Status != model.RunFailed || nr.Policy == nil || nr.Policy.Regola != policy.RegolaFuoriDaNetguard ||
		!strings.Contains(nr.Error, "evil.com non è negli ambiti autorizzati dei team di chi lancia il workflow comune (rosso)") {
		t.Fatalf("fuori dagli ambiti dopo il gate: %+v %+v", nr, nr.Policy)
	}
	nr = esitoNodo(t, r, wf.Nodes[1].ID)
	if nr.Status != model.RunSuccess || nr.Policy == nil || nr.Policy.Netguard != "applica" {
		t.Fatalf("dentro gli ambiti dopo il gate: %+v %+v", nr, nr.Policy)
	}
	c.mu.Lock()
	v := c.visti["schema@so"]
	c.mu.Unlock()
	if len(v) != 1 || v[0].NetScope == nil || v[0].NetScope.Mode != "applica" || !slices.Equal(v[0].NetScope.Targets, []string{"ok.example.com"}) {
		t.Fatalf("ambiti al nodo dopo il gate: %+v", v)
	}
	if len(c.visti["grezzo@so"]) != 0 {
		t.Fatal("il nodo fuori dagli ambiti è partito")
	}

	// Una ripresa senza segno nel contesto eredita il lancio del run
	// ripreso; con il segno vale chi riprende, con i richiedenti del run
	// ripreso dopo i suoi.
	if rip := lancioDelRun(context.Background(), model.WorkflowRun{}, "", salvato.Lancio); !reflect.DeepEqual(rip, anna) {
		t.Fatalf("ripresa senza segno: %+v", rip)
	}
	admin := runctx.Lancio{Soggetto: policy.Soggetto{Tipo: policy.SoggettoPersona, Ruolo: "admin"}, Origine: policy.OrigineManuale,
		Richiedenti: []identita.Identita{identita.DiPersona("sub-admin", "")}}
	conAnna := admin
	conAnna.Richiedenti = append(slices.Clone(admin.Richiedenti), anna.Richiedenti...)
	if l := lancioDelRun(runctx.ConLancio(context.Background(), admin), model.WorkflowRun{}, "", salvato.Lancio); !reflect.DeepEqual(l, conAnna) {
		t.Fatalf("ripresa con il segno: %+v", l)
	}
	// Senza credenziali chi riprende non aggiunge nessuno; un lancio salvato
	// prima delle identità le ricava dal soggetto; la stessa identità non si
	// ripete.
	if l := lancioDelRun(runctx.ConLancio(context.Background(), runctx.Lancio{}), model.WorkflowRun{}, "", salvato.Lancio); !reflect.DeepEqual(l.Richiedenti, anna.Richiedenti) || l.Soggetto != (policy.Soggetto{}) {
		t.Fatalf("ripresa senza credenziali: %+v", l)
	}
	if l := lancioDelRun(runctx.ConLancio(context.Background(), admin), model.WorkflowRun{}, "", `{"tipo":"persona","nome":"vecchio@example.com"}`); !reflect.DeepEqual(l.Richiedenti,
		[]identita.Identita{identita.DiPersona("sub-admin", ""), identita.DiPersona("vecchio@example.com", "vecchio@example.com")}) {
		t.Fatalf("ripresa di un lancio salvato prima delle identità: %+v", l)
	}
	if l := lancioDelRun(runctx.ConLancio(context.Background(), anna), model.WorkflowRun{}, "", salvato.Lancio); !reflect.DeepEqual(l, anna) {
		t.Fatalf("ripresa di chi aveva lanciato: %+v", l)
	}
	// La prosecuzione tiene il lancio salvato anche con un altro segno.
	if l := lancioDelRun(runctx.ConLancio(context.Background(), admin), salvato, "", ""); !reflect.DeepEqual(l, anna) {
		t.Fatalf("prosecuzione con il segno: %+v", l)
	}
	// Un run salvato prima di WorkflowRun.Lancio ricade sul trigger.
	tr := uint(4)
	if l := lancioDelRun(context.Background(), model.WorkflowRun{TriggerID: &tr}, "", ""); l.Soggetto != soggettoTrigger(4) {
		t.Fatalf("run vecchio: %+v", l)
	}
}
