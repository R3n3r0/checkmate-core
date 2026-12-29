package assets

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

func TestCRUD(t *testing.T) {
	s, db := newStore(t)
	a, err := s.Create(dto.AssetRequest{Host: "http://10.0.0.1:8080/", Owner: "team-a", Tags: []string{"dmz"}, Criticality: "critical"}, "token operator")
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == 0 || a.Host != "10.0.0.1" || a.UpdatedBy != "token operator" || !reflect.DeepEqual(a.Tags, []string{"dmz"}) || a.Open != 0 || a.MaxSeverity != "" {
		t.Fatalf("create: %+v", a)
	}
	// Lo stesso host scritto in un altro modo è un doppione.
	if _, err := s.Create(dto.AssetRequest{Host: "10.0.0.1"}, ""); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("doppione: %v", err)
	}

	now := time.Now().UTC()
	fs := []model.Finding{
		{Fingerprint: "a", WorkflowID: 1, Asset: "10.0.0.1", Host: "10.0.0.1", Kind: "open-port", Key: "tcp/22", Severity: "high", SeverityRank: 3, Title: "x", Status: model.FindingOpen, FirstSeen: now, LastSeen: now},
		{Fingerprint: "b", WorkflowID: 1, Asset: "10.0.0.1", Host: "10.0.0.1", Kind: "open-port", Key: "tcp/80", Severity: "low", SeverityRank: 1, Title: "y", Status: model.FindingOpen, FirstSeen: now, LastSeen: now},
		{Fingerprint: "c", WorkflowID: 1, Asset: "10.0.0.1", Host: "10.0.0.1", Kind: "open-port", Key: "tcp/99", Severity: "critical", SeverityRank: 4, Title: "z", Status: model.FindingResolved, FirstSeen: now, LastSeen: now},
	}
	if err := db.Create(&fs).Error; err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(a.ID)
	if err != nil || got.Open != 2 || got.MaxSeverity != "high" {
		t.Fatalf("get: %+v %v", got, err)
	}

	// Update sostituisce tutto: i tag tolti e la criticità azzerata restano
	// vuoti.
	up, err := s.Update(a.ID, dto.AssetRequest{Host: "10.0.0.1", Owner: "team-b"}, "ops@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if up.Owner != "team-b" || len(up.Tags) != 0 || up.Criticality != "" || up.UpdatedBy != "ops@example.com" || up.Open != 2 {
		t.Fatalf("update: %+v", up)
	}
	var row model.AssetMeta
	db.First(&row, a.ID)
	if row.Tags != "" || row.CriticalityRank != 0 {
		t.Fatalf("riga dopo update: %+v", row)
	}

	b, err := s.Create(dto.AssetRequest{Host: "10.0.0.2"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(b.ID, dto.AssetRequest{Host: "10.0.0.1"}, ""); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("update su un host già preso: %v", err)
	}
	if _, err := s.Update(999, dto.AssetRequest{Host: "10.0.0.9"}, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update inesistente: %v", err)
	}
	if _, err := s.Update(b.ID, dto.AssetRequest{Host: ""}, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("update non valido: %v", err)
	}
	if err := s.Delete(b.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(b.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete due volte: %v", err)
	}
	if _, err := s.Get(b.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get cancellato: %v", err)
	}
	// I finding non si toccano.
	var n int64
	db.Model(&model.Finding{}).Count(&n)
	if n != 3 {
		t.Fatalf("finding: %d", n)
	}
}
