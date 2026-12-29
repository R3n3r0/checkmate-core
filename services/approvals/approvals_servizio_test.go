package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/runctx"
)

// registroVuoto è il registry sotto il decoratore, senza plugin.
type registroVuoto struct{}

func (registroVuoto) Execute(context.Context, string, plugincontract.Input) (plugincontract.Output, error) {
	return plugincontract.Output{}, errors.New("plugin inesistente")
}
func (registroVuoto) ManifestOf(string) (plugincontract.Manifest, bool) {
	return plugincontract.Manifest{}, false
}
func (registroVuoto) Get(string) (pluginhost.Entry, bool) { return pluginhost.Entry{}, false }
func (registroVuoto) List() []pluginhost.Entry            { return nil }

// Fuori da un run (POST /api/plugins/execute) il nodo non apre nulla.
func TestNodoFuoriDaUnRun(t *testing.T) {
	e := New(registroVuoto{})
	if _, err := e.Execute(context.Background(), ID, plugincontract.Input{}); err == nil || !strings.Contains(err.Error(), "non disponibili") {
		t.Fatalf("senza servizio: %v", err)
	}
	e.Servizio = NuovoServizio(&Store{}, nil)
	if _, err := e.Execute(context.Background(), ID, plugincontract.Input{}); err == nil || !strings.Contains(err.Error(), "solo dentro un run") {
		t.Fatalf("fuori da un run: %v", err)
	}
	ctx := runctx.ConRun(context.Background(), runctx.Nuovo(1, 1, nil))
	ctx = runctx.ConNodo(ctx, runctx.Nodo{ID: 2, Iterazione: "1"})
	if _, err := e.Execute(ctx, ID, plugincontract.Input{}); err == nil || !strings.Contains(err.Error(), "ciclo") {
		t.Fatalf("dentro un ciclo: %v", err)
	}
	if _, ok := e.Get(ID); !ok {
		t.Fatal("il nodo manca dal catalogo")
	}
	if err := e.ValidaConfig(ID, json.RawMessage(`{"on_timeout":"boh"}`)); err == nil {
		t.Fatal("config non valida accettata al salvataggio")
	}
}

func TestPermessiDecisione(t *testing.T) {
	s := NuovoServizio(&Store{}, nil)
	ora := time.Now().UTC()
	s.now = func() time.Time { return ora }
	a := &model.Approval{Status: model.ApprovalPending, ApproverRole: model.RoleOperator, ExpiresAt: ora.Add(time.Hour)}
	vietata := func(err error) bool {
		var de *DecisioneError
		return errors.As(err, &de) && de.Vietata
	}
	if err := s.PuoDecidere(a, Decisore{Ruolo: model.RoleOperator}); err != nil {
		t.Fatalf("operator: %v", err)
	}
	if err := s.PuoDecidere(a, Decisore{Ruolo: model.RoleViewer}); !vietata(err) {
		t.Fatalf("viewer: %v", err)
	}
	a.ApproverRole = model.RoleAdmin
	if err := s.PuoDecidere(a, Decisore{Ruolo: model.RoleOperator}); !vietata(err) {
		t.Fatalf("operator su richiesta admin: %v", err)
	}
	a.Approvers = `["ciso@example.com"]`
	if err := s.PuoDecidere(a, Decisore{Ruolo: model.RoleAdmin}); !vietata(err) {
		t.Fatalf("token admin con elenco di persone: %v", err)
	}
	if err := s.PuoDecidere(a, Decisore{Ruolo: model.RoleAdmin, SSO: true, Email: "altro@example.com"}); !vietata(err) {
		t.Fatalf("email non in elenco: %v", err)
	}
	if err := s.PuoDecidere(a, Decisore{Ruolo: model.RoleAdmin, SSO: true, Email: "ciso@example.com"}); !vietata(err) {
		t.Fatalf("un'email non verificata non vale come approvatore: %v", err)
	}
	if err := s.PuoDecidere(a, Decisore{Ruolo: model.RoleAdmin, SSO: true, Email: "CISO@example.com", EmailVerificata: true}); err != nil {
		t.Fatalf("email in elenco: %v", err)
	}
	// Scaduta o già decisa: 409, non 403.
	a.ExpiresAt = ora
	if err := s.PuoDecidere(a, Decisore{Ruolo: model.RoleAdmin, SSO: true, Email: "ciso@example.com", EmailVerificata: true}); err == nil || vietata(err) {
		t.Fatalf("scaduta: %v", err)
	}
	a.ExpiresAt, a.Status = ora.Add(time.Hour), model.ApprovalApproved
	if err := s.PuoDecidere(a, Decisore{Ruolo: model.RoleAdmin, SSO: true, Email: "ciso@example.com", EmailVerificata: true}); err == nil || vietata(err) {
		t.Fatalf("già decisa: %v", err)
	}
}

// TestIDComePluginhost verifica che pluginhost, che non può importare questo
// package, riconosca il gate con lo stesso ID e la stessa uscita: è su questi
// che si basano le porte con RequiresApproval.
func TestIDComePluginhost(t *testing.T) {
	if ID != pluginhost.NodoApprovazione {
		t.Fatalf("ID %q diverso da pluginhost.NodoApprovazione %q", ID, pluginhost.NodoApprovazione)
	}
	if PortApproved != pluginhost.PortaApprovato {
		t.Fatalf("PortApproved %q diversa da pluginhost.PortaApprovato %q", PortApproved, pluginhost.PortaApprovato)
	}
}
