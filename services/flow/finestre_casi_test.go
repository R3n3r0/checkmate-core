package flow

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	// I fusi come nel binario del server.
	_ "time/tzdata"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// TestFinestraDopoLApprovazione: la finestra si valuta all'ora in cui il
// nodo parte davvero, non a quella del lancio. Un run lanciato fuori orario
// che aspetta un'approvazione e prosegue in orario ha il nodo dopo il gate
// negato.
func TestFinestraDopoLApprovazione(t *testing.T) {
	s, c, _ := servizioStato(t)
	s.UsaPolicy(fonteFissa{regoleInOrario(t)})
	o := &orologioFinto{}
	s.orologio = o.adesso
	team := "rosso"
	wf, err := s.Create(&dto.WorkflowCreateRequest{Name: "gate-ticket", Team: &team,
		Nodes: []dto.NodeCreateDTO{
			{Key: "g", Name: "g", PluginID: "gate@so"},
			{Key: "t", Name: "t", PluginID: "ticket@so", Config: json.RawMessage(`{"base_url":"https://jira.example.com"}`)},
		},
		Edges: []dto.EdgeCreateDTO{{FromKey: "g", FromPort: "approved", ToKey: "t", ToPort: "in"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Lanciato lunedì alle 22: il gate (senza writes:external) parte e
	// aspetta.
	o.imposta(time.Date(2026, 11, 30, 22, 0, 0, 0, roma(t)))
	r, err := s.Run(context.Background(), wf.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != model.RunWaiting {
		t.Fatalf("il run doveva fermarsi al gate: %s", r.Status)
	}
	// Approvato martedì alle 9: il ticket cade nella finestra.
	o.imposta(time.Date(2026, 12, 1, 9, 0, 0, 0, roma(t)))
	c.mu.Lock()
	c.approvato = true
	c.mu.Unlock()
	r, err = s.Prosegui(context.Background(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	nr := esitoNodo(t, r, wf.Nodes[1].ID)
	if nr.Status != model.RunFailed || !strings.Contains(nr.Error, "(finestra lun-ven 08:00-19:00 Europe/Rome)") {
		t.Fatalf("dopo l'approvazione in orario: %+v %+v", nr, nr.Policy)
	}
	if len(c.visti["ticket@so"]) != 0 {
		t.Fatal("il ticket è partito in orario")
	}
}

// TestFinestraNellaPrevisione: la previsione valuta le finestre all'ora
// attuale (l'orologio del servizio) e lo dice nel motivo di ogni nodo; senza
// regole con finestre il motivo non cambia.
func TestFinestraNellaPrevisione(t *testing.T) {
	s, _, _ := servizioStato(t)
	s.UsaPolicy(fonteFissa{regoleInOrario(t)})
	o := &orologioFinto{}
	s.orologio = o.adesso
	team := "rosso"
	wf, err := s.Create(&dto.WorkflowCreateRequest{Name: "ticket", Team: &team,
		Nodes: []dto.NodeCreateDTO{
			{Key: "t", Name: "t", PluginID: "ticket@so", Config: json.RawMessage(`{"base_url":"https://jira.example.com"}`)},
			{Key: "c", Name: "c", PluginID: "cieco@so"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	o.imposta(time.Date(2026, 11, 30, 10, 0, 0, 0, roma(t)))
	p, err := s.SpiegaPolicy(wf.ID, runctx.Lancio{Origine: policy.OrigineManuale})
	if err != nil {
		t.Fatal(err)
	}
	nota := fmt.Sprintf(NotaFinestre, "2026-11-30 09:00")
	if len(p.Items) != 2 {
		t.Fatalf("previsione: %+v", p.Items)
	}
	for _, it := range p.Items {
		if !strings.HasSuffix(it.Motivo, nota) {
			t.Fatalf("nodo %s: motivo %q, atteso che finisca con %q", it.NodeName, it.Motivo, nota)
		}
		atteso := "consenti"
		if it.NodeName == "t" {
			atteso = "nega"
		}
		if it.Esito != atteso {
			t.Fatalf("nodo %s: %+v", it.NodeName, it.PolicyDecision)
		}
	}
	o.imposta(time.Date(2026, 11, 30, 20, 0, 0, 0, roma(t)))
	p, err = s.SpiegaPolicy(wf.ID, runctx.Lancio{Origine: policy.OrigineManuale})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range p.Items {
		if it.Esito != "consenti" {
			t.Fatalf("fuori orario, nodo %s: %+v", it.NodeName, it.PolicyDecision)
		}
	}

	s.UsaPolicy(fonteFissa{policy.Nuovo()})
	p, err = s.SpiegaPolicy(wf.ID, runctx.Lancio{Origine: policy.OrigineManuale})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range p.Items {
		if strings.Contains(it.Motivo, "finestre valutate") {
			t.Fatalf("nota senza finestre: %q", it.Motivo)
		}
	}
}
