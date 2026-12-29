package findings

import (
	"bytes"
	"encoding/csv"
	"errors"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

func TestTriageCommentiECSV(t *testing.T) {
	s, db := newStore(t)
	orologioFermo(s)
	record(t, s, 1, model.RunSuccess, out(finding("10.0.0.1", "tcp/23", plugincontract.SeverityCritical, "telnet")))
	id := byKey(t, db, "tcp/23").ID

	c, err := s.AddComment(id, "  da verificare\ncon il fornitore  ", "ada@example.com")
	if err != nil || c.Text != "da verificare\ncon il fornitore" || c.Author != "ada@example.com" {
		t.Fatalf("commento: %+v %v", c, err)
	}
	if _, err := s.AddComment(id, "secondo", "bob"); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"vuoto": "   ", "lungo": strings.Repeat("é", MaxCommentRunes+1), "bidi": "a‮b"} {
		if _, err := s.AddComment(id, text, "x"); !errors.Is(err, ErrTriageInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.AddComment(999999, "x", "x"); err == nil {
		t.Fatal("commento a un finding che non esiste")
	}
	d := dettaglio(t, s, "tcp/23")
	if len(d.Comments) != 2 || d.Comments[0].Author != "ada@example.com" || d.Comments[1].Text != "secondo" {
		t.Fatalf("commenti nel dettaglio, dal più vecchio: %+v", d.Comments)
	}

	triage(t, s, "tcp/23", dto.TriageRequest{State: ptr("false_positive"), Reason: ptr("=banner finto"), Assignee: ptr("bob")})
	var buf bytes.Buffer
	if err := s.WriteCSV(&buf, Filter{}); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("csv: %v %v", rows, err)
	}
	n := len(rows[0])
	if strings.Join(rows[0][n-6:], ",") != "triage_state,triage_reason,triage_expires_at,assignee,triage_updated_by,triage_updated_at" {
		t.Fatalf("intestazione: %v", rows[0])
	}
	if rows[1][n-6] != "false_positive" || rows[1][n-5] != "'=banner finto" || rows[1][n-3] != "bob" || rows[1][n-1] == "" {
		t.Fatalf("riga: %v", rows[1][n-6:])
	}
}
