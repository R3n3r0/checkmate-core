package findingevents

import (
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findings"
)

func TestSoppressiDalTriage(t *testing.T) {
	e := New(&registroFinto{})
	e.Findings = metaFinti{}
	futuro, passato := time.Now().Add(24*time.Hour), time.Now().Add(-time.Hour)
	fp := riga("10.0.0.1", "tcp/23", "high")
	fp.TriageState = model.TriageFalsePositive
	accettato := riga("10.0.0.2", "tcp/23", "high")
	accettato.TriageState, accettato.TriageExpiresAt = model.TriageAcceptedRisk, &futuro
	scaduto := riga("10.0.0.3", "tcp/23", "high")
	scaduto.TriageState, scaduto.TriageExpiresAt = model.TriageAcceptedRisk, &passato
	risolto := riga("10.0.0.4", "tcp/23", "high")
	risolto.TriageState, risolto.Status, risolto.ResolvedAt = model.TriageFalsePositive, model.FindingResolved, &ora
	fase := NuovaFase(9, 3)
	fase.Registra([]findings.Transizione{
		{Tipo: model.FindingEventNew, Finding: fp},
		{Tipo: model.FindingEventReopened, Finding: accettato},
		{Tipo: model.FindingEventReopened, Finding: scaduto},
		{Tipo: model.FindingEventResolved, Finding: risolto},
	}, true, nil)

	out, err := esegui(t, e, fase, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if ev := lista(t, out.Data[PortEvents]); len(ev) != 2 || ev[0]["event"] != "reopened" || ev[1]["event"] != "resolved" ||
		ev[0]["triage_state"] != "accepted_risk" {
		t.Fatalf("eventi senza i soppressi: %v", ev)
	}
	if out.Data[PortNew] != nil {
		t.Fatalf("new del falso positivo emesso: %v", out.Data[PortNew])
	}
	if r := out.Data[PortResult].(map[string]any); r["suppressed"] != 2 {
		t.Fatalf("suppressed = %v", r["suppressed"])
	}
	out, err = esegui(t, e, fase, `{"include_suppressed":true}`)
	if err != nil || len(lista(t, out.Data[PortEvents])) != 4 {
		t.Fatalf("include_suppressed: %v %v", out.Data, err)
	}
}
