package flow

import (
	"errors"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/approvals"
	"go-va-continous-scanner/services/identita"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// TestApprovazioneSenzaServizio: senza il servizio delle approvazioni il
// nodo fallisce con il motivo invece di partire.
func TestApprovazioneSenzaServizio(t *testing.T) {
	a := nuovoAmbienteAppr(t, reteInterna)
	a.s.UsaApprovazioni(nil)
	wf := a.unNodo(t, `{"host":"10.0.0.5"}`)
	r, _ := a.s.Run(lanciatoDa("anna@example.com"), wf.ID)
	nr := esitoNodo(t, r, wf.Nodes[0].ID)
	if r.Status != model.RunFailed || !strings.Contains(nr.Error, "non gestisce le approvazioni") || a.c.quante("scan@t") != 0 {
		t.Fatalf("senza servizio: run %s, %+v", r.Status, nr)
	}
}

// TestPrevisioneApprovazione: SpiegaPolicy dice "approvazione" per il nodo,
// con la regola e il motivo, senza aprire richieste.
func TestPrevisioneApprovazione(t *testing.T) {
	a := nuovoAmbienteAppr(t, reteInterna)
	wf := a.unNodo(t, `{"host":"10.0.0.5"}`)
	p, err := a.s.SpiegaPolicy(wf.ID, runctx.Lancio{Origine: policy.OrigineManuale})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Items) != 1 || p.Items[0].Esito != "approvazione" || p.Items[0].Regola != "db:5" || !strings.HasPrefix(p.Items[0].Motivo, PrefissoPrevisione) || p.Items[0].Approvazione != nil {
		t.Fatalf("previsione: %+v", p.Items)
	}
	if len(a.richieste(t)) != 0 {
		t.Fatal("la previsione ha aperto una richiesta")
	}
}

// TestSenzaRegoleApprovazione: senza regole "approvazione" il nodo parte
// come prima e nessuna richiesta si apre.
func TestSenzaRegoleApprovazione(t *testing.T) {
	a := nuovoAmbienteAppr(t)
	wf := a.unNodo(t, `{"host":"10.0.0.5"}`)
	r, _ := a.s.Run(lanciatoDa("anna@example.com"), wf.ID)
	nr := esitoNodo(t, r, wf.Nodes[0].ID)
	if r.Status != model.RunSuccess || nr.Policy == nil || nr.Policy.Esito != "consenti" || nr.Policy.Approvazione != nil || len(a.richieste(t)) != 0 {
		t.Fatalf("senza regole: run %s, %+v", r.Status, nr.Policy)
	}
}

// TestApprovazionePolicyDaTrigger: un run lanciato da un trigger porta chi
// l'ha creato, che non decide la richiesta della policy (anche se l'IdP
// ora non manda l'email); un altro sì. Con un trigger creato prima che lo
// si salvasse il richiedente è ignoto e la decide chiunque abbia il ruolo.
// Un lancio salvato prima delle identità le ricava dal soggetto.
func TestApprovazionePolicyDaTrigger(t *testing.T) {
	a := nuovoAmbienteAppr(t, reteInterna)
	wf := a.unNodo(t, `{"host":"10.0.0.5"}`)
	sc := NewScheduler(a.db, a.s)
	anna := identita.DiPersona("sub-anna", "anna@example.com")
	tr, err := sc.CreateTriggerCon(wf.ID, dto.TriggerCreateRequest{CronExpr: "@daily"}, anna)
	if err != nil {
		t.Fatal(err)
	}
	if tr.CreatedBy != "persona:sub=sub-anna;email=anna@example.com" {
		t.Fatalf("CreatedBy %q", tr.CreatedBy)
	}
	if err := sc.Fire(tr.ID); err != nil {
		t.Fatal(err)
	}
	rs := a.richieste(t)
	if len(rs) != 1 || rs[0].RequestedBy != tr.CreatedBy {
		t.Fatalf("richieste dal trigger: %+v", rs)
	}
	var de *approvals.DecisioneError
	annaSenzaEmail := approvals.Decisore{Ruolo: model.RoleOperator, Nome: "sub-anna", Identita: identita.DiPersona("sub-anna", "")}
	if _, err := a.appr.Decidi(rs[0].ID, "approve", annaSenzaEmail, ""); !errors.As(err, &de) || !de.Vietata || !strings.Contains(de.Motivo, "creato il trigger") {
		t.Fatalf("chi ha creato il trigger approva: %v", err)
	}
	if _, err := a.appr.Decidi(rs[0].ID, "approve", bea, ""); err != nil {
		t.Fatal(err)
	}

	// Un trigger di prima: richiedente ignoto.
	vecchio, err := sc.CreateTriggerCon(wf.ID, dto.TriggerCreateRequest{CronExpr: "@weekly"}, identita.Identita{})
	if err != nil {
		t.Fatal(err)
	}
	if vecchio.CreatedBy != "" {
		t.Fatalf("CreatedBy senza autore %q", vecchio.CreatedBy)
	}
	if err := sc.Fire(vecchio.ID); err != nil {
		t.Fatal(err)
	}
	rs = a.richieste(t)
	if len(rs) != 2 || rs[1].RequestedBy != identita.Ignoto {
		t.Fatalf("richiesta da un trigger senza autore: %+v", rs)
	}
	annaDecide := approvals.Decisore{Ruolo: model.RoleOperator, Nome: "anna", Identita: anna}
	if err := a.appr.PuoDecidere(&rs[1], annaDecide); err != nil {
		t.Fatalf("richiedente ignoto: %v", err)
	}

	// Un lancio salvato prima delle identità (passo 6b) non ha
	// richiedenti: li ricava dal soggetto il servizio delle approvazioni.
	l, ok := leggiLancio(`{"tipo":"persona","nome":"anna@example.com","origine":"manuale"}`)
	if !ok || len(l.Richiedenti) != 0 {
		t.Fatalf("lancio vecchio: %+v", l)
	}
	if chi := approvals.Richiedenti(l); len(chi) != 1 || !chi[0].Stessa(identita.DiPersona("", "Anna@example.com")) {
		t.Fatalf("richiedenti del lancio vecchio: %+v", chi)
	}
}
