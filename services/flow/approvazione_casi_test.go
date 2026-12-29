package flow

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/approvals"
	"go-va-continous-scanner/services/identita"
	"go-va-continous-scanner/services/policy"
)

// TestApprovazionePolicyApprovata: il nodo non parte e il run è WAITING con
// una richiesta della policy (regola, giro, chi ha lanciato, riassunto con
// i bersagli); chi ha lanciato non la decide; approvata da un'altra persona,
// alla prosecuzione il nodo parte una volta, con la decisione nel run.
func TestApprovazionePolicyApprovata(t *testing.T) {
	a := nuovoAmbienteAppr(t, reteInterna)
	wf := a.unNodo(t, `{"host":"10.0.0.5"}`)
	r, err := a.s.Run(lanciatoDa("anna@example.com"), wf.ID)
	if err != nil {
		t.Fatal(err)
	}
	nr := esitoNodo(t, r, wf.Nodes[0].ID)
	if r.Status != model.RunWaiting || nr.Status != model.RunWaiting || a.c.quante("scan@t") != 0 {
		t.Fatalf("run %s, nodo %s, chiamate %d", r.Status, nr.Status, a.c.quante("scan@t"))
	}
	if nr.Policy == nil || nr.Policy.Esito != "approvazione" || nr.Policy.Regola != "db:5" || nr.Policy.Approvazione == nil || nr.Policy.Approvazione.Stato != "pending" || nr.Policy.Approvazione.Scade == nil {
		t.Fatalf("decisione registrata: %+v", nr.Policy)
	}
	if !strings.Contains(r.Error, "in attesa di approvazione") || !strings.Contains(nr.Error, "in attesa di approvazione") {
		t.Fatalf("motivo dell'attesa: %q / %q", r.Error, nr.Error)
	}
	rs := a.richieste(t)
	if len(rs) != 1 {
		t.Fatalf("richieste: %d", len(rs))
	}
	q := rs[0]
	if q.Kind != model.ApprovalKindPolicy || q.Rule != "db:5" || q.RequestedBy != "persona:sub=sub-anna@example.com;email=anna@example.com" || q.Iterazione != "" ||
		q.SignedLinks || q.ApproverRole != model.RoleOperator || q.OnTimeout != approvals.ScadenzaFallisce || q.NodeID != wf.Nodes[0].ID || q.RunID != r.ID {
		t.Fatalf("richiesta: %+v", q)
	}
	if !strings.Contains(q.Title, "scansione (scan@t)") || !strings.Contains(q.Message, `la regola "rete-interna" chiede un'approvazione per l'effetto net:private: serve il change`) {
		t.Fatalf("titolo e messaggio: %q / %q", q.Title, q.Message)
	}
	var sommario map[string]any
	if err := json.Unmarshal([]byte(q.Summary), &sommario); err != nil {
		t.Fatalf("riassunto non JSON: %v %q", err, q.Summary)
	}
	if sommario["regola"] != "db:5" || sommario["plugin"] != "scan@t" || fmt.Sprint(sommario["bersagli"]) != "[10.0.0.5]" || sommario["lanciato_da"] != "persona anna@example.com" {
		t.Fatalf("riassunto: %v", sommario)
	}

	// Chi ha lanciato non decide, nemmeno con un'altra grafia dell'email.
	var de *approvals.DecisioneError
	if _, err := a.appr.Decidi(q.ID, "approve", anna, ""); !errors.As(err, &de) || !de.Vietata || !strings.Contains(de.Motivo, "chi ha lanciato il run") {
		t.Fatalf("auto-approvazione: %v", err)
	}
	if err := a.appr.PuoDecidere(&q, anna); err == nil {
		t.Fatal("PuoDecidere ammette chi ha lanciato")
	}
	// Un viewer nemmeno.
	if _, err := a.appr.Decidi(q.ID, "approve", approvals.Decisore{Ruolo: model.RoleViewer, Identita: identita.DiPersona("x", "")}, ""); !errors.As(err, &de) || !de.Vietata {
		t.Fatalf("viewer: %v", err)
	}
	// Prima della decisione la prosecuzione torna in attesa sulla stessa
	// richiesta, senza aprirne un'altra.
	r = a.prosegui(t, r.ID)
	if r.Status != model.RunWaiting || len(a.richieste(t)) != 1 || a.c.quante("scan@t") != 0 {
		t.Fatalf("prosecuzione senza decisione: %s, %d richieste", r.Status, len(a.richieste(t)))
	}

	if _, err := a.appr.Decidi(q.ID, "approve", bea, "ok"); err != nil {
		t.Fatal(err)
	}
	r = a.prosegui(t, r.ID)
	nr = esitoNodo(t, r, wf.Nodes[0].ID)
	if r.Status != model.RunSuccess || nr.Status != model.RunSuccess || a.c.quante("scan@t") != 1 {
		t.Fatalf("dopo l'approvazione: run %s, nodo %+v, chiamate %d", r.Status, nr, a.c.quante("scan@t"))
	}
	if nr.Policy == nil || nr.Policy.Esito != "approvazione" || nr.Policy.Approvazione == nil || nr.Policy.Approvazione.Stato != "approved" || nr.Policy.Approvazione.DecisaDa != "bea@example.com" {
		t.Fatalf("decisione dopo l'approvazione: %+v %+v", nr.Policy, nr.Policy.Approvazione)
	}
	if len(a.richieste(t)) != 1 {
		t.Fatal("l'approvazione valida non apre richieste nuove")
	}
}

// TestApprovazionePolicyRifiutata: rifiutata, alla prosecuzione il nodo
// fallisce con il motivo e chi ha rifiutato, senza partire.
func TestApprovazionePolicyRifiutata(t *testing.T) {
	a := nuovoAmbienteAppr(t, reteInterna)
	wf := a.unNodo(t, `{"host":"10.0.0.5"}`)
	r, _ := a.s.Run(lanciatoDa("anna@example.com"), wf.ID)
	q := a.richieste(t)[0]
	if _, err := a.appr.Decidi(q.ID, "reject", bea, "non adesso"); err != nil {
		t.Fatal(err)
	}
	r = a.prosegui(t, r.ID)
	nr := esitoNodo(t, r, wf.Nodes[0].ID)
	if r.Status != model.RunFailed || nr.Status != model.RunFailed || a.c.quante("scan@t") != 0 ||
		!strings.Contains(nr.Error, "è stata rifiutata da bea@example.com: non adesso") {
		t.Fatalf("rifiutata: run %s, nodo %+v", r.Status, nr)
	}
	if nr.Policy == nil || nr.Policy.Approvazione == nil || nr.Policy.Approvazione.Stato != "rejected" {
		t.Fatalf("decisione: %+v", nr.Policy)
	}
}

// TestApprovazionePolicyScaduta: alla scadenza il controllo periodico la
// chiude, e alla prosecuzione il nodo fallisce.
func TestApprovazionePolicyScaduta(t *testing.T) {
	a := nuovoAmbienteAppr(t, reteInterna)
	wf := a.unNodo(t, `{"host":"10.0.0.5"}`)
	r, _ := a.s.Run(lanciatoDa("anna@example.com"), wf.ID)
	q := a.richieste(t)[0]
	if err := a.db.Model(&model.Approval{}).Where("id = ?", q.ID).Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	a.appr.Controlla()
	r = a.prosegui(t, r.ID)
	nr := esitoNodo(t, r, wf.Nodes[0].ID)
	if r.Status != model.RunFailed || !strings.Contains(nr.Error, "è scaduta senza decisione") || a.c.quante("scan@t") != 0 {
		t.Fatalf("scaduta: run %s, nodo %+v", r.Status, nr)
	}
}

// TestApprovazionePolicyRegolaCambiata: la decisione si rifà alla
// prosecuzione. Regola tolta: il nodo parte senza chiedere, e la richiesta
// aperta si annulla. Regola diventata "nega": il nodo è negato anche con
// l'approvazione data.
func TestApprovazionePolicyRegolaCambiata(t *testing.T) {
	a := nuovoAmbienteAppr(t, reteInterna)
	wf := a.unNodo(t, `{"host":"10.0.0.5"}`)
	r, _ := a.s.Run(lanciatoDa("anna@example.com"), wf.ID)
	a.fonte.imposta(policy.Nuovo())
	r = a.prosegui(t, r.ID)
	nr := esitoNodo(t, r, wf.Nodes[0].ID)
	if r.Status != model.RunSuccess || a.c.quante("scan@t") != 1 || nr.Policy == nil || nr.Policy.Esito != "consenti" {
		t.Fatalf("regola tolta: run %s, nodo %+v", r.Status, nr)
	}
	if q := a.richieste(t)[0]; q.Status != model.ApprovalCancelled || !strings.Contains(q.Comment, "non chiede più") {
		t.Fatalf("richiesta rimasta: %+v", q)
	}

	// Approvata, ma nel frattempo la regola nega.
	a.fonte.imposta(policy.Nuovo(reteInterna))
	r, _ = a.s.Run(lanciatoDa("anna@example.com"), wf.ID)
	rs := a.richieste(t)
	q := rs[len(rs)-1]
	if _, err := a.appr.Decidi(q.ID, "approve", bea, ""); err != nil {
		t.Fatal(err)
	}
	nega := reteInterna
	nega.Nome, nega.Esito = "mai-rete-interna", policy.EsitoNega
	a.fonte.imposta(policy.Nuovo(nega))
	r = a.prosegui(t, r.ID)
	nr = esitoNodo(t, r, wf.Nodes[0].ID)
	if r.Status != model.RunFailed || nr.Policy == nil || nr.Policy.Esito != "nega" || !strings.Contains(nr.Error, `"mai-rete-interna" nega`) || a.c.quante("scan@t") != 1 {
		t.Fatalf("regola diventata nega: run %s, nodo %+v", r.Status, nr)
	}
}
