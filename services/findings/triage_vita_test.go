package findings

import (
	"errors"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// TestTriageCicloDiVita percorre l'incrocio fra triage e ciclo di vita:
// risoluzione, ricomparsa, conferma della correzione, gravità che sale.
func TestTriageCicloDiVita(t *testing.T) {
	s, db := newStore(t)
	ora := orologioFermo(s)
	a := finding("10.0.0.1", "tcp/23", plugincontract.SeverityHigh, "telnet")
	b := finding("10.0.0.1", "tcp/21", plugincontract.SeverityMedium, "ftp")
	c := finding("10.0.0.2", "tcp/80", plugincontract.SeverityLow, "http")
	d := finding("10.0.0.2", "tcp/3306", plugincontract.SeverityCritical, "mysql")
	record(t, s, 1, model.RunSuccess, out(a, b, c, d))

	fp := triage(t, s, "tcp/23", dto.TriageRequest{State: ptr("false_positive"), Reason: ptr("honeypot")})
	if fp.TriageState != model.TriageFalsePositive || fp.TriageUpdatedBy != "ada@example.com" || fp.TriageReason != "honeypot" {
		t.Fatalf("falso positivo: %+v", fp.FindingDTO)
	}
	scade := ora.AddDate(0, 0, 10).Format("2006-01-02")
	triage(t, s, "tcp/21", dto.TriageRequest{State: ptr("accepted_risk"), Reason: ptr("rete isolata"), ExpiresAt: &scade, Assignee: ptr("team-rete")})
	triage(t, s, "tcp/80", dto.TriageRequest{State: ptr("acknowledged"), Assignee: ptr("bob")})
	triage(t, s, "tcp/3306", dto.TriageRequest{State: ptr("fixed_pending_verification")})

	// La stessa richiesta due volte non scrive una seconda voce.
	triage(t, s, "tcp/80", dto.TriageRequest{State: ptr("acknowledged")})
	if h := storiaTriage(t, s, "tcp/80"); len(h) != 1 || h[0].ToAssignee != "bob" || h[0].Cause != model.TriageCauseUser {
		t.Fatalf("storia di tcp/80: %+v", h)
	}

	// Attivi: senza falso positivo e rischio accettato.
	page, err := s.List(Filter{Status: model.FindingOpen, Triage: TriageActive, Page: 1, Size: 50})
	if err != nil || page.Total != 2 {
		t.Fatalf("attivi: %d %v", page.Total, err)
	}
	for _, q := range []struct {
		f    Filter
		want int64
	}{
		{Filter{Triage: TriageSuppressed}, 2},
		{Filter{Triage: "accepted_risk"}, 1},
		{Filter{Triage: "none"}, 0},
		{Filter{Assignee: "team-rete"}, 1},
		{Filter{Assignee: NoValue}, 2},
		{Filter{ExpiresWithin: 30}, 1},
		{Filter{ExpiresWithin: 5}, 0},
	} {
		q.f.Page, q.f.Size = 1, 50
		p, err := s.List(q.f)
		if err != nil || p.Total != q.want {
			t.Errorf("%+v: %d, attesi %d (%v)", q.f, p.Total, q.want, err)
		}
	}
	by, _ := s.OpenBySeverity()
	if by["high"] != 0 || by["medium"] != 0 || by["critical"] != 1 || by["low"] != 1 {
		t.Fatalf("aperti per gravità: %v", by)
	}
	sum, err := s.Summary(0)
	if err != nil {
		t.Fatal(err)
	}
	if sum.OpenTotal != 2 || sum.AcceptedTotal != 1 || sum.FalsePositiveTotal != 1 || sum.AcceptedExpiring30d != 1 {
		t.Fatalf("riepilogo: %+v", sum)
	}

	// Run 2: spariscono a, b e c; d c'è ancora.
	*ora = ora.Add(time.Hour)
	record(t, s, 2, model.RunSuccess, out(d))
	if got := dettaglio(t, s, "tcp/23"); got.Status != model.FindingResolved || got.TriageState != model.TriageFalsePositive {
		t.Fatalf("il falso positivo risolto resta tale: %s %s", got.Status, got.TriageState)
	}
	if got := dettaglio(t, s, "tcp/21"); got.TriageState != model.TriageAcceptedRisk {
		t.Fatalf("il rischio accettato risolto resta tale: %s", got.TriageState)
	}
	got := dettaglio(t, s, "tcp/80")
	if got.TriageState != model.TriageNone || got.Assignee != "bob" || got.TriageUpdatedBy != model.TriageSystemActor {
		t.Fatalf("preso in carico e risolto torna none, l'assegnatario resta: %+v", got.FindingDTO)
	}
	if h := storiaTriage(t, s, "tcp/80"); h[0].Cause != model.TriageCauseResolved || h[0].RunID != 2 || h[0].Actor != model.TriageSystemActor {
		t.Fatalf("voce della risoluzione: %+v", h[0])
	}
	if got := dettaglio(t, s, "tcp/3306"); got.TriageState != model.TriageAcknowledged {
		t.Fatalf("corretto ma ancora visto torna preso in carico: %s", got.TriageState)
	}
	if h := storiaTriage(t, s, "tcp/3306"); h[0].Cause != model.TriageCauseSeenAgain || h[0].FromState != model.TriageFixedPending {
		t.Fatalf("voce della ricomparsa: %+v", h[0])
	}

	// Run 3: a e b ricompaiono e mantengono la decisione.
	*ora = ora.Add(time.Hour)
	record(t, s, 3, model.RunSuccess, out(a, b, d))
	if got := dettaglio(t, s, "tcp/23"); got.Status != model.FindingOpen || got.TriageState != model.TriageFalsePositive {
		t.Fatalf("falso positivo riaperto: %s %s", got.Status, got.TriageState)
	}
	if got := dettaglio(t, s, "tcp/21"); got.TriageState != model.TriageAcceptedRisk {
		t.Fatalf("rischio accettato riaperto: %s", got.TriageState)
	}

	// Run 4: la gravità del rischio accettato sale e va rivalutato; quella
	// del falso positivo no.
	*ora = ora.Add(time.Hour)
	b.Severity, a.Severity = plugincontract.SeverityCritical, plugincontract.SeverityCritical
	record(t, s, 4, model.RunSuccess, out(a, b, d))
	if got := dettaglio(t, s, "tcp/21"); got.TriageState != model.TriageNone || got.TriageReason != "" || got.TriageExpiresAt != nil {
		t.Fatalf("rischio accettato con gravità salita: %+v", got.FindingDTO)
	}
	if h := storiaTriage(t, s, "tcp/21"); h[0].Cause != model.TriageCauseEscalated || h[0].Reason != "rete isolata" {
		t.Fatalf("voce della gravità salita: %+v", h[0])
	}
	if got := dettaglio(t, s, "tcp/23"); got.TriageState != model.TriageFalsePositive {
		t.Fatalf("il falso positivo resta: %s", got.TriageState)
	}

	// Un finding risolto non si prende in carico né si segna come corretto.
	*ora = ora.Add(time.Hour)
	record(t, s, 5, model.RunSuccess, out(a, b))
	_, err = s.Triage(byKey(t, db, "tcp/3306").ID, dto.TriageRequest{State: ptr("acknowledged")}, "x")
	if !errors.Is(err, ErrTriageConflict) {
		t.Fatalf("acknowledged su un risolto: %v", err)
	}

	// Cancellare il workflow porta via storia e commenti.
	if _, err := s.AddComment(byKey(t, db, "tcp/23").ID, "visto", "x"); err != nil {
		t.Fatal(err)
	}
	if err := DeleteWorkflow(db, 1); err != nil {
		t.Fatal(err)
	}
	var n int64
	db.Model(&model.FindingTriageEvent{}).Count(&n)
	if n != 0 {
		t.Fatalf("voci del triage rimaste: %d", n)
	}
	db.Model(&model.FindingComment{}).Count(&n)
	if n != 0 {
		t.Fatalf("commenti rimasti: %d", n)
	}
}
