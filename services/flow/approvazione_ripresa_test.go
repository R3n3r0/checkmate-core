package flow

import (
	"context"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/approvals"
	"go-va-continous-scanner/services/identita"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// TestApprovazionePolicyRunFallito: un run che fallisce per un altro nodo
// mentre uno aspetta l'approvazione è FAILED, e la richiesta si annulla:
// una ripresa (un run nuovo) chiede di nuovo, e chi riprende si aggiunge ai
// richiedenti della catena.
func TestApprovazionePolicyRunFallito(t *testing.T) {
	a := nuovoAmbienteAppr(t, reteInterna)
	team := "web"
	wf, err := a.s.Create(&dto.WorkflowCreateRequest{Name: "misto", Team: &team, Nodes: []dto.NodeCreateDTO{
		{Key: "a", Name: "a", PluginID: "scan@t", Config: json.RawMessage(`{"host":"10.0.0.1"}`)},
		{Key: "b", Name: "b", PluginID: "rotto@t"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := a.s.Run(lanciatoDa("anna@example.com"), wf.ID)
	if r.Status != model.RunFailed {
		t.Fatalf("run %s", r.Status)
	}
	if q := a.richieste(t)[0]; q.Status != model.ApprovalCancelled {
		t.Fatalf("richiesta di un run fallito: %+v", q)
	}
	rr, err := a.s.Riprendi(lanciatoDa("bea@example.com"), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	rs := a.richieste(t)
	if rr.Status != model.RunFailed || len(rs) != 2 || rs[1].RunID != rr.ID ||
		rs[1].RequestedBy != "persona:sub=sub-bea@example.com;email=bea@example.com,persona:sub=sub-anna@example.com;email=anna@example.com" {
		t.Fatalf("ripresa: %s, %+v", rr.Status, rs)
	}
	// La ripresa della ripresa porta tutta la catena, dal lancio salvato
	// del run ripreso.
	rr2, err := a.s.Riprendi(lanciatoDa("carla@example.com"), rr.ID)
	if err != nil {
		t.Fatal(err)
	}
	rs = a.richieste(t)
	if len(rs) != 3 || rs[2].RunID != rr2.ID || rs[2].RequestedBy != "persona:sub=sub-carla@example.com;email=carla@example.com,"+rs[1].RequestedBy {
		t.Fatalf("ripresa della ripresa: %+v", rs)
	}
}

// TestApprovazionePolicyRipresaAltraCredenziale: anna lancia, bea rifiuta e
// il run fallisce; lo riprende un token API. La richiesta della ripresa non
// la decide anna (né il token): chi ha lanciato il run ripreso resta fra i
// richiedenti, anche se a riprendere è un'altra credenziale. La decide bea,
// che aveva solo rifiutato.
func TestApprovazionePolicyRipresaAltraCredenziale(t *testing.T) {
	a := nuovoAmbienteAppr(t, reteInterna)
	wf := a.unNodo(t, `{"host":"10.0.0.5"}`)
	r, _ := a.s.Run(lanciatoDa("anna@example.com"), wf.ID)
	rs := a.richieste(t)
	if r.Status != model.RunWaiting || len(rs) != 1 {
		t.Fatalf("run %s, richieste %+v", r.Status, rs)
	}
	if _, err := a.appr.Decidi(rs[0].ID, "reject", bea, ""); err != nil {
		t.Fatal(err)
	}
	if r = a.prosegui(t, r.ID); r.Status != model.RunFailed {
		t.Fatalf("rifiutata: run %s", r.Status)
	}
	chiave := identita.DiAPIKey(7, "ci")
	ctx := runctx.ConLancio(context.Background(), runctx.Lancio{
		Soggetto: policy.Soggetto{Tipo: policy.SoggettoAPIKey, Nome: "ci", Ruolo: model.RoleOperator}, Origine: policy.OrigineAPI,
		Richiedenti: []identita.Identita{chiave}})
	rr, err := a.s.Riprendi(ctx, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	rs = a.richieste(t)
	if rr.Status != model.RunWaiting || len(rs) != 2 || rs[1].RunID != rr.ID || rs[1].Status != model.ApprovalPending {
		t.Fatalf("ripresa: run %s, richieste %+v", rr.Status, rs)
	}
	if _, err := a.appr.Decidi(rs[1].ID, "approve", anna, ""); err == nil {
		t.Fatal("anna approva il suo nodo riprendendo il run con un token API")
	}
	if _, err := a.appr.Decidi(rs[1].ID, "approve", approvals.Decisore{Ruolo: model.RoleOperator, Nome: "api-key ci", Identita: chiave}, ""); err == nil {
		t.Fatal("il token che ha ripreso approva la ripresa")
	}
	if _, err := a.appr.Decidi(rs[1].ID, "approve", bea, ""); err != nil {
		t.Fatal(err)
	}
	if r = a.prosegui(t, rr.ID); r.Status != model.RunSuccess || a.c.quante("scan@t") != 1 {
		t.Fatalf("approvata da bea: run %s, chiamate %d", r.Status, a.c.quante("scan@t"))
	}
}
