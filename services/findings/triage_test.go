package findings

import (
	"errors"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
)

// orologioFermo sostituisce l'orologio dello store con uno che si muove solo
// quando il test lo sposta.
func orologioFermo(s *Store) *time.Time {
	ora := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return ora }
	return &ora
}

func ptr(s string) *string { return &s }

func triage(t *testing.T, s *Store, key string, req dto.TriageRequest) *dto.FindingDetailDTO {
	t.Helper()
	f := byKey(t, s.db, key)
	d, err := s.Triage(f.ID, req, "ada@example.com")
	if err != nil {
		t.Fatalf("triage %s: %v", key, err)
	}
	return d
}

func storiaTriage(t *testing.T, s *Store, key string) []dto.TriageEventDTO {
	t.Helper()
	h, err := s.TriageHistory(byKey(t, s.db, key).ID)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func dettaglio(t *testing.T, s *Store, key string) *dto.FindingDetailDTO {
	t.Helper()
	d, err := s.Get(byKey(t, s.db, key).ID)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestTriageValidazione(t *testing.T) {
	ora := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	ok := []dto.TriageRequest{
		{State: ptr("acknowledged")},
		{Assignee: ptr("  team-rete  ")},
		{State: ptr("false_positive"), Reason: ptr("banner finto")},
		{State: ptr("accepted_risk"), Reason: ptr("rete isolata"), ExpiresAt: ptr("2026-12-31")},
		{State: ptr("accepted_risk"), Reason: ptr("rete isolata"), ExpiresAt: ptr("2027-03-01T12:00:00Z")},
		{State: ptr("accepted_risk"), Reason: ptr("fino a stasera"), ExpiresAt: ptr("2026-03-01")},
		{State: ptr("accepted_risk"), Reason: ptr("un anno"), ExpiresAt: ptr("2027-03-01")},
		{State: ptr("none"), Assignee: ptr("")},
	}
	for i, req := range ok {
		if _, err := leggiCambio(req, ora); err != nil {
			t.Errorf("%d: rifiutata: %v", i, err)
		}
	}
	bad := map[string]dto.TriageRequest{
		"vuota":                   {},
		"stato sconosciuto":       {State: ptr("ignorato")},
		"motivo senza stato":      {Reason: ptr("x"), Assignee: ptr("a")},
		"fp senza motivo":         {State: ptr("false_positive")},
		"ar senza scadenza":       {State: ptr("accepted_risk"), Reason: ptr("x")},
		"ar senza motivo":         {State: ptr("accepted_risk"), ExpiresAt: ptr("2026-06-01")},
		"scadenza passata":        {State: ptr("accepted_risk"), Reason: ptr("x"), ExpiresAt: ptr("2026-02-28")},
		"istante passato":         {State: ptr("accepted_risk"), Reason: ptr("x"), ExpiresAt: ptr("2026-03-01T11:00:00Z")},
		"scadenza oltre un anno":  {State: ptr("accepted_risk"), Reason: ptr("x"), ExpiresAt: ptr("2027-03-02")},
		"scadenza illeggibile":    {State: ptr("accepted_risk"), Reason: ptr("x"), ExpiresAt: ptr("domani")},
		"scadenza su altro stato": {State: ptr("acknowledged"), ExpiresAt: ptr("2026-06-01")},
		"motivo troppo lungo":     {State: ptr("false_positive"), Reason: ptr(strings.Repeat("a", MaxTriageReason+1))},
		"assegnatario su righe":   {Assignee: ptr("a\nb")},
		"assegnatario bidi":       {Assignee: ptr("a‮b")},
		"assegnatario lungo":      {Assignee: ptr(strings.Repeat("a", MaxAssignee+1))},
	}
	for name, req := range bad {
		if _, err := leggiCambio(req, ora); !errors.Is(err, ErrTriageInvalid) {
			t.Errorf("%s: atteso ErrTriageInvalid, avuto %v", name, err)
		}
	}
}
