package flow

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	// I fusi come nel binario del server.
	_ "time/tzdata"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"
)

// orologioFinto è un orologio che i test spostano mentre l'engine lo legge
// da più goroutine.
type orologioFinto struct {
	mu  sync.Mutex
	ora time.Time
}

func (o *orologioFinto) imposta(t time.Time) {
	o.mu.Lock()
	o.ora = t
	o.mu.Unlock()
}

func (o *orologioFinto) adesso() time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.ora
}

// regoleInOrario: niente ticket (writes:external) ai workflow del team
// rosso nei giorni feriali dalle 8 alle 19 di Roma.
func regoleInOrario(t *testing.T) *policy.Insieme {
	t.Helper()
	f, err := policy.ParseFinestra("lun-ven 08:00-19:00 Europe/Rome")
	if err != nil {
		t.Fatal(err)
	}
	return policy.Nuovo(policy.Regola{
		ID: "db:3", Nome: "niente-ticket-in-orario", Team: "rosso", Origine: policy.OrigineDB,
		Effetti: []string{"writes:external"}, Finestre: []policy.Finestra{f}, Esito: policy.EsitoNega,
	})
}

func roma(t *testing.T) *time.Location {
	t.Helper()
	l, err := time.LoadLocation("Europe/Rome")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// TestFinestraNelNodo: lo stesso nodo è negato dentro la finestra, con la
// finestra nel motivo, e parte fuori.
func TestFinestraNelNodo(t *testing.T) {
	s, c, _ := servizioStato(t)
	s.UsaPolicy(fonteFissa{regoleInOrario(t)})
	o := &orologioFinto{}
	s.orologio = o.adesso
	team := "rosso"
	wf, err := s.Create(&dto.WorkflowCreateRequest{Name: "ticket", Team: &team,
		Nodes: []dto.NodeCreateDTO{{Key: "t", Name: "t", PluginID: "ticket@so", Config: json.RawMessage(`{"base_url":"https://jira.example.com"}`)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Lunedì 30 novembre 2026 alle 10 di Roma: dentro.
	o.imposta(time.Date(2026, 11, 30, 10, 0, 0, 0, roma(t)))
	r, err := s.Run(context.Background(), wf.ID)
	if err != nil {
		t.Fatal(err)
	}
	nr := esitoNodo(t, r, wf.Nodes[0].ID)
	want := `la regola "niente-ticket-in-orario" nega l'effetto writes:external (finestra lun-ven 08:00-19:00 Europe/Rome)`
	if r.Status != model.RunFailed || nr.Status != model.RunFailed || nr.Error != want || nr.Policy == nil || nr.Policy.Regola != "db:3" {
		t.Fatalf("dentro la finestra: run %s, nodo %+v %+v", r.Status, nr, nr.Policy)
	}
	if len(c.visti["ticket@so"]) != 0 {
		t.Fatal("il nodo negato è partito")
	}
	// Alle 19 in punto è già fuori; sabato pure.
	for _, ora := range []time.Time{time.Date(2026, 11, 30, 19, 0, 0, 0, roma(t)), time.Date(2026, 12, 5, 10, 0, 0, 0, roma(t))} {
		o.imposta(ora)
		r, err = s.Run(context.Background(), wf.ID)
		if err != nil {
			t.Fatal(err)
		}
		if nr := esitoNodo(t, r, wf.Nodes[0].ID); r.Status != model.RunSuccess || nr.Policy == nil || nr.Policy.Esito != "consenti" {
			t.Fatalf("fuori dalla finestra (%s): run %s, nodo %+v %+v", ora, r.Status, nr, nr.Policy)
		}
	}
}
