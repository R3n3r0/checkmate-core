package findings

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/accesso"
)

func TestTriageInBlocco(t *testing.T) {
	s, db := newStore(t)
	orologioFermo(s)
	record(t, s, 1, model.RunSuccess, out(
		finding("10.0.0.1", "tcp/23", plugincontract.SeverityCritical, "telnet"),
		finding("10.0.0.1", "tcp/21", plugincontract.SeverityHigh, "ftp"),
		finding("10.0.0.1", "tcp/80", plugincontract.SeverityLow, "http"),
	))
	record(t, s, 2, model.RunSuccess, out(
		finding("10.0.0.1", "tcp/23", plugincontract.SeverityCritical, "telnet"),
		finding("10.0.0.1", "tcp/21", plugincontract.SeverityHigh, "ftp"),
	))
	a, b, risolto := byKey(t, db, "tcp/23").ID, byKey(t, db, "tcp/21").ID, byKey(t, db, "tcp/80").ID
	req := dto.BulkTriageRequest{IDs: []uint{a, b, a, risolto, 999999}, TriageRequest: dto.TriageRequest{State: ptr("acknowledged"), Assignee: ptr("bob")}}
	res, err := s.TriageBulk(req, "ada")
	if err != nil {
		t.Fatal(err)
	}
	if res.Updated != 2 || res.Unchanged != 0 || len(res.Errors) != 2 || res.Errors[0].ID != risolto || res.Errors[1].ID != 999999 {
		t.Fatalf("risultato: %+v", res)
	}
	res, _ = s.TriageBulk(req, "ada")
	if res.Updated != 0 || res.Unchanged != 2 {
		t.Fatalf("ripetuta: %+v", res)
	}
	// Assegnare soltanto vale anche per i risolti.
	res, _ = s.TriageBulk(dto.BulkTriageRequest{IDs: []uint{risolto}, TriageRequest: dto.TriageRequest{Assignee: ptr("carla")}}, "ada")
	if res.Updated != 1 || len(res.Errors) != 0 {
		t.Fatalf("assegnazione di un risolto: %+v", res)
	}

	troppi := make([]uint, MaxBulkTriage+1)
	for i := range troppi {
		troppi[i] = uint(i + 1)
	}
	for name, r := range map[string]dto.BulkTriageRequest{
		"senza id":        {TriageRequest: dto.TriageRequest{State: ptr("acknowledged")}},
		"troppi":          {IDs: troppi, TriageRequest: dto.TriageRequest{State: ptr("acknowledged")}},
		"id zero":         {IDs: []uint{0}, TriageRequest: dto.TriageRequest{State: ptr("acknowledged")}},
		"modifica vuota":  {IDs: []uint{a}},
		"fp senza motivo": {IDs: []uint{a}, TriageRequest: dto.TriageRequest{State: ptr("false_positive")}},
	} {
		if _, err := s.TriageBulk(r, "ada"); !errors.Is(err, ErrTriageInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestTriageBulkPerTeam: la modifica in blocco tocca solo i finding dei
// workflow che l'accesso gestisce. I comuni (team "") e quelli di altri team
// risultano non trovati, come la scrittura sul singolo finding che il
// perimetro nega a chi non lo gestisce. Un accesso pieno (o nil) li tocca
// tutti, comuni compresi.
func TestTriageBulkPerTeam(t *testing.T) {
	s, db := newStore(t)
	orologioFermo(s)
	// Tre workflow: team a, team b e comune, con un finding ciascuno.
	ids := map[string]uint{}
	for i, team := range []string{"a", "b", ""} {
		w := model.Workflow{Name: "wf-" + team, Team: team}
		if err := db.Create(&w).Error; err != nil {
			t.Fatal(err)
		}
		f := model.Finding{
			Fingerprint: strings.Repeat(strconv.Itoa(i), 32), WorkflowID: w.ID,
			Asset: "10.0.0." + strconv.Itoa(i), Host: "10.0.0." + strconv.Itoa(i), Kind: "open-port", Key: "tcp/22",
			Severity: string(plugincontract.SeverityHigh), SeverityRank: plugincontract.SeverityHigh.Rank(),
			Title: "SSH", Status: model.FindingOpen, FirstSeen: s.now(), LastSeen: s.now(), TriageState: model.TriageNone,
		}
		if err := db.Create(&f).Error; err != nil {
			t.Fatal(err)
		}
		ids[team] = f.ID
	}

	req := func() dto.BulkTriageRequest {
		return dto.BulkTriageRequest{
			IDs:           []uint{ids["a"], ids["b"], ids[""]},
			TriageRequest: dto.TriageRequest{State: ptr("acknowledged")},
		}
	}

	// Operatore del team a: modifica solo il suo, comune e b "non trovati".
	accA := accesso.PerTeam([]string{"a"})
	res, err := s.TriageBulkPer(req(), "tina", &accA)
	if err != nil {
		t.Fatal(err)
	}
	if res.Updated != 1 || len(res.Errors) != 2 {
		t.Fatalf("team a: %+v", res)
	}
	for _, e := range res.Errors {
		if e.ID == ids["a"] || e.Error != "finding non trovato" {
			t.Fatalf("errore inatteso: %+v", e)
		}
	}
	stato := func(id uint) model.TriageState {
		var f model.Finding
		if err := db.Select("triage_state").First(&f, id).Error; err != nil {
			t.Fatal(err)
		}
		return f.TriageState
	}
	if stato(ids["a"]) != model.TriageAcknowledged {
		t.Fatal("il finding del team a doveva cambiare")
	}
	if stato(ids[""]) != model.TriageNone || stato(ids["b"]) != model.TriageNone {
		t.Fatal("il finding comune o del team b non doveva cambiare")
	}

	// Operatore senza team: non tocca niente, nemmeno il comune.
	accNessuno := accesso.PerTeam(nil)
	res, err = s.TriageBulkPer(req(), "noteam", &accNessuno)
	if err != nil {
		t.Fatal(err)
	}
	if res.Updated != 0 || len(res.Errors) != 3 {
		t.Fatalf("senza team: %+v", res)
	}

	// Accesso pieno (nil): tocca anche il comune e quello di b.
	res, err = s.TriageBulkPer(req(), "admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Updated != 2 || res.Unchanged != 1 || len(res.Errors) != 0 {
		t.Fatalf("pieno: %+v", res)
	}
	if stato(ids[""]) != model.TriageAcknowledged || stato(ids["b"]) != model.TriageAcknowledged {
		t.Fatal("l'accesso pieno doveva cambiare comune e team b")
	}
}
