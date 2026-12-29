package flow

import (
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

// TestApprovazionePolicyNelCiclo: ogni giro chiede la sua approvazione, con
// la sua iterazione; il collettore non gira finché un giro aspetta (non
// raccoglie un ciclo a metà). Un giro approvato e uno no: alla
// prosecuzione il ciclo riparte, il giro approvato parte, l'altro torna ad
// aspettare sulla stessa richiesta. Approvati tutti, il ciclo si completa.
// Un giro rifiutato fallisce solo lui.
func TestApprovazionePolicyNelCiclo(t *testing.T) {
	a := nuovoAmbienteAppr(t, reteInterna)
	a.c.elementi = []any{"10.0.0.1", "10.0.0.2"}
	wf := cicloAppr(t, a, true)
	scan, racc := nodoDi(wf, "scansione"), nodoDi(wf, "raccogli")
	r, _ := a.s.Run(lanciatoDa("anna@example.com"), wf.ID)
	rs := a.richieste(t)
	if r.Status != model.RunWaiting || len(rs) != 2 || rs[0].Iterazione == rs[1].Iterazione || a.c.quante("scan@t") != 0 || a.c.quante("raccogli@t") != 0 {
		t.Fatalf("run %s, richieste %+v, chiamate scan %d raccogli %d", r.Status, rs, a.c.quante("scan@t"), a.c.quante("raccogli@t"))
	}
	giri := map[string]model.Approval{}
	for _, q := range rs {
		giri[q.Iterazione] = q
	}
	if !strings.Contains(giri["0"].Summary, "10.0.0.1") || !strings.Contains(giri["1"].Summary, "10.0.0.2") {
		t.Fatalf("ogni giro ha i suoi bersagli: %+v", giri)
	}
	attese := 0
	for _, nr := range r.NodeRuns {
		if nr.NodeID == scan && nr.Status == model.RunWaiting && nr.Policy != nil && nr.Policy.Approvazione != nil {
			attese++
		}
		if nr.NodeID == racc {
			t.Fatalf("il collettore ha un esito durante l'attesa: %+v", nr)
		}
	}
	if attese != 2 {
		t.Fatalf("giri in attesa: %d", attese)
	}

	if _, err := a.appr.Decidi(giri["0"].ID, "approve", bea, ""); err != nil {
		t.Fatal(err)
	}
	r = a.prosegui(t, r.ID)
	if r.Status != model.RunWaiting || len(a.richieste(t)) != 2 || a.c.quante("scan@t") != 1 || a.c.quante("raccogli@t") != 0 {
		t.Fatalf("un giro approvato: run %s, %d richieste, scan %d, raccogli %d", r.Status, len(a.richieste(t)), a.c.quante("scan@t"), a.c.quante("raccogli@t"))
	}

	if _, err := a.appr.Decidi(giri["1"].ID, "approve", bea, ""); err != nil {
		t.Fatal(err)
	}
	r = a.prosegui(t, r.ID)
	// Il ciclo riparte da capo: il giro 0 gira di nuovo (approvato con la
	// stessa impronta), il giro 1 per la prima volta.
	if r.Status != model.RunSuccess || a.c.quante("scan@t") != 3 || a.c.quante("raccogli@t") != 1 || len(a.richieste(t)) != 2 {
		t.Fatalf("tutti approvati: run %s, scan %d, raccogli %d", r.Status, a.c.quante("scan@t"), a.c.quante("raccogli@t"))
	}

	// Un giro rifiutato: fallisce lui, l'altro parte, il run fallisce.
	r, _ = a.s.Run(lanciatoDa("anna@example.com"), wf.ID)
	rs = a.richieste(t)[2:]
	if len(rs) != 2 {
		t.Fatalf("richieste del secondo run: %d", len(rs))
	}
	for _, q := range rs {
		dec := "approve"
		if q.Iterazione == "1" {
			dec = "reject"
		}
		if _, err := a.appr.Decidi(q.ID, dec, bea, ""); err != nil {
			t.Fatal(err)
		}
	}
	r = a.prosegui(t, r.ID)
	falliti := 0
	for _, nr := range r.NodeRuns {
		if nr.NodeID == scan && nr.Status == model.RunFailed && nr.Iterazione == "1" && strings.Contains(nr.Error, "rifiutata") {
			falliti++
		}
	}
	if r.Status != model.RunFailed || falliti != 1 {
		t.Fatalf("giro rifiutato: run %s, %+v", r.Status, r.NodeRuns)
	}
}

// TestApprovazionePolicyInParallelo: due nodi in parallelo che chiedono
// l'approvazione aprono due richieste; il run aspetta tutte e due. Deciso
// il primo, alla prosecuzione parte lui e l'altro torna ad aspettare sulla
// sua; deciso il secondo, parte lui e il primo si riusa senza rigirare.
func TestApprovazionePolicyInParallelo(t *testing.T) {
	a := nuovoAmbienteAppr(t, reteInterna)
	team := "web"
	wf, err := a.s.Create(&dto.WorkflowCreateRequest{Name: "due", Team: &team, Nodes: []dto.NodeCreateDTO{
		{Key: "a", Name: "a", PluginID: "scan@t", Config: json.RawMessage(`{"host":"10.0.0.1"}`)},
		{Key: "b", Name: "b", PluginID: "scan@t", Config: json.RawMessage(`{"host":"10.0.0.2"}`)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := a.s.Run(lanciatoDa("anna@example.com"), wf.ID)
	rs := a.richieste(t)
	if r.Status != model.RunWaiting || len(rs) != 2 || rs[0].NodeID == rs[1].NodeID {
		t.Fatalf("run %s, richieste %+v", r.Status, rs)
	}
	perNodo := map[uint]model.Approval{rs[0].NodeID: rs[0], rs[1].NodeID: rs[1]}
	na, nb := nodoDi(wf, "a"), nodoDi(wf, "b")
	if _, err := a.appr.Decidi(perNodo[na].ID, "approve", bea, ""); err != nil {
		t.Fatal(err)
	}
	r = a.prosegui(t, r.ID)
	if r.Status != model.RunWaiting || esitoNodo(t, r, na).Status != model.RunSuccess || esitoNodo(t, r, nb).Status != model.RunWaiting ||
		len(a.richieste(t)) != 2 || a.c.quante("scan@t") != 1 {
		t.Fatalf("primo approvato: run %s, %+v", r.Status, r.NodeRuns)
	}
	if _, err := a.appr.Decidi(perNodo[nb].ID, "approve", bea, ""); err != nil {
		t.Fatal(err)
	}
	r = a.prosegui(t, r.ID)
	if r.Status != model.RunSuccess || a.c.quante("scan@t") != 2 {
		t.Fatalf("tutti approvati: run %s, chiamate %d", r.Status, a.c.quante("scan@t"))
	}
}
