package findings

import (
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// TestTriageSLA: rischi accettati e falsi positivi non sono in ritardo e non
// arrivano a sla-breaches.
func TestTriageSLA(t *testing.T) {
	s, _ := newStore(t)
	orologioFermo(s)
	record(t, s, 1, model.RunSuccess, out(
		finding("10.0.0.1", "tcp/23", plugincontract.SeverityCritical, "telnet"),
		finding("10.0.0.1", "tcp/21", plugincontract.SeverityCritical, "ftp"),
		finding("10.0.0.1", "tcp/80", plugincontract.SeverityCritical, "http"),
	))
	for _, k := range []string{"tcp/23", "tcp/21", "tcp/80"} {
		invecchia(t, s, k, 30)
	}
	if n, _ := s.CountOverdue(); n != 3 {
		t.Fatalf("in ritardo prima del triage: %d", n)
	}
	triage(t, s, "tcp/23", dto.TriageRequest{State: ptr("false_positive"), Reason: ptr("banner")})
	scade := s.now().AddDate(0, 1, 0).Format("2006-01-02")
	triage(t, s, "tcp/21", dto.TriageRequest{State: ptr("accepted_risk"), Reason: ptr("x"), ExpiresAt: &scade})
	if n, _ := s.CountOverdue(); n != 1 {
		t.Fatalf("in ritardo dopo il triage: %d", n)
	}
	scaduti, _, err := s.Scaduti(Filter{}, 100)
	if err != nil || len(scaduti) != 1 || scaduti[0].Key != "tcp/80" {
		t.Fatalf("sla-breaches: %+v %v", scaduti, err)
	}
	if d := dettaglio(t, s, "tcp/23"); d.Overdue || d.DueAt == nil {
		t.Fatalf("il falso positivo ha la scadenza ma non è in ritardo: %+v", d.FindingDTO)
	}
	p, _ := s.List(Filter{Overdue: true, Page: 1, Size: 10})
	if p.Total != 1 {
		t.Fatalf("filtro overdue: %d", p.Total)
	}
}

// TestTriageScadenza: un rischio accettato scaduto vale none per le letture
// subito, e ScadiTriage lo riscrive con la sua voce nella storia.
func TestTriageScadenza(t *testing.T) {
	s, _ := newStore(t)
	ora := orologioFermo(s)
	record(t, s, 1, model.RunSuccess, out(
		finding("10.0.0.1", "tcp/23", plugincontract.SeverityCritical, "telnet"),
		finding("10.0.0.1", "tcp/21", plugincontract.SeverityHigh, "ftp"),
	))
	scade := ora.AddDate(0, 0, 2).Format("2006-01-02")
	triage(t, s, "tcp/23", dto.TriageRequest{State: ptr("accepted_risk"), Reason: ptr("in dismissione"), ExpiresAt: &scade, Assignee: ptr("ops")})
	lontana := ora.AddDate(0, 6, 0).Format(time.RFC3339)
	triage(t, s, "tcp/21", dto.TriageRequest{State: ptr("accepted_risk"), Reason: ptr("fornitore"), ExpiresAt: &lontana})

	*ora = ora.AddDate(0, 0, 3)
	got := dettaglio(t, s, "tcp/23")
	if got.TriageState != model.TriageNone || got.TriageExpiresAt != nil || got.Assignee != "ops" {
		t.Fatalf("scaduto, prima della riscrittura: %+v", got.FindingDTO)
	}
	p, _ := s.List(Filter{Triage: "accepted_risk", Page: 1, Size: 10})
	if p.Total != 1 || p.Items[0].Key != "tcp/21" {
		t.Fatalf("rischi accettati: %+v", p)
	}
	p, _ = s.List(Filter{Triage: TriageActive, Page: 1, Size: 10})
	if p.Total != 1 || p.Items[0].Key != "tcp/23" {
		t.Fatalf("attivi: %+v", p)
	}
	hosts, err := s.Hosts(Filter{Page: 1, Size: 10})
	if err != nil || len(hosts.Items) != 1 {
		t.Fatalf("host: %+v %v", hosts, err)
	}
	if bt := hosts.Items[0].ByTriage; bt["none"] != 1 || bt["accepted_risk"] != 1 || bt["false_positive"] != 0 {
		t.Fatalf("conteggi per triage dell'host: %v", bt)
	}

	n, err := s.ScadiTriage()
	if err != nil || n != 1 {
		t.Fatalf("scaduti: %d %v", n, err)
	}
	if n, _ := s.ScadiTriage(); n != 0 {
		t.Fatalf("seconda passata: %d", n)
	}
	h := storiaTriage(t, s, "tcp/23")
	if len(h) != 2 || h[0].Cause != model.TriageCauseExpired || h[0].FromState != model.TriageAcceptedRisk ||
		h[0].ToState != model.TriageNone || h[0].Actor != model.TriageSystemActor || h[0].Reason != "in dismissione" {
		t.Fatalf("storia dopo la scadenza: %+v", h)
	}
	if row := byKey(t, s.db, "tcp/23"); row.TriageState != model.TriageNone || row.TriageExpiresAt != nil || row.Assignee != "ops" {
		t.Fatalf("riga riscritta: %+v", row)
	}
}

// TestScadiNonSovrascriveUnRinnovo: fra la lettura dei rischi scaduti e la
// loro riscrittura una persona rinnova l'accettazione con una nuova
// scadenza. Il rinnovo resta, e nella storia non compare una scadenza.
func TestScadiNonSovrascriveUnRinnovo(t *testing.T) {
	s, _ := newStore(t)
	ora := orologioFermo(s)
	record(t, s, 1, model.RunSuccess, out(finding("10.0.0.1", "tcp/23", plugincontract.SeverityCritical, "telnet")))
	scade := ora.AddDate(0, 0, 1).Format("2006-01-02")
	triage(t, s, "tcp/23", dto.TriageRequest{State: ptr("accepted_risk"), Reason: ptr("in dismissione"), ExpiresAt: &scade})
	*ora = ora.AddDate(0, 0, 3)

	// La lettura di ScadiTriage, prima del rinnovo.
	letta := byKey(t, s.db, "tcp/23")
	nuova := ora.AddDate(0, 1, 0).Format("2006-01-02")
	triage(t, s, "tcp/23", dto.TriageRequest{State: ptr("accepted_risk"), Reason: ptr("proroga"), ExpiresAt: &nuova})

	n, err := s.scadi([]model.Finding{letta}, *ora)
	if err != nil || n != 0 {
		t.Fatalf("scadi: %d %v", n, err)
	}
	if row := byKey(t, s.db, "tcp/23"); row.TriageState != model.TriageAcceptedRisk || row.TriageReason != "proroga" || row.TriageExpiresAt == nil {
		t.Fatalf("il rinnovo è stato sovrascritto: %+v", row)
	}
	for _, e := range storiaTriage(t, s, "tcp/23") {
		if e.Cause == model.TriageCauseExpired {
			t.Fatalf("scadenza scritta nella storia di un rischio rinnovato: %+v", e)
		}
	}
}
