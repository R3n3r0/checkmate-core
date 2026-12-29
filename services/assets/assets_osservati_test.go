package assets

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

func TestOsservati(t *testing.T) {
	s, db := newStore(t)
	manuale, err := s.Create(dto.AssetRequest{Host: "nostro.example", Owner: "web"}, "op")
	if err != nil || manuale.Status != model.AssetConfirmed {
		t.Fatalf("create: %+v %v", manuale, err)
	}
	if _, err := s.Create(dto.AssetRequest{Host: "cdn.example", Status: model.AssetExcluded}, "op"); err != nil {
		t.Fatal(err)
	}

	t1 := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	n, err := s.Osservati(map[string]string{
		"nostro.example": "workflow 1 · tls-check", "cdn.example": "workflow 1 · web-crawl", "nuovo.example": "workflow 1 · subdomain-enum",
	}, t1)
	if err != nil || n != 1 {
		t.Fatalf("nuovi = %d, %v", n, err)
	}
	t2 := t1.Add(24 * time.Hour)
	if n, err := s.Osservati(map[string]string{"nuovo.example": "workflow 2 · altro"}, t2); err != nil || n != 0 {
		t.Fatalf("secondo giro: %d, %v", n, err)
	}

	var righe []model.AssetMeta
	db.Order("host").Find(&righe)
	per := map[string]model.AssetMeta{}
	for _, r := range righe {
		per[r.Host] = r
	}
	nuovo := per["nuovo.example"]
	if nuovo.Status != model.AssetDiscovered || nuovo.Source != "workflow 1 · subdomain-enum" || nuovo.UpdatedBy != AttoreScoperta ||
		!nuovo.FirstSeen.Equal(t1) || !nuovo.LastSeen.Equal(t2) {
		t.Fatalf("nuovo = %+v", nuovo)
	}
	// Chi c'era già resta com'è: solo l'avvistamento cambia.
	if m := per["nostro.example"]; m.Status != model.AssetConfirmed || m.Owner != "web" || m.Source != "" || !m.LastSeen.Equal(t1) {
		t.Fatalf("manuale = %+v", m)
	}
	if per["cdn.example"].Status != model.AssetExcluded {
		t.Fatalf("l'escluso deve restare escluso: %+v", per["cdn.example"])
	}

	// La modifica senza status non conferma uno scoperto; con status sì.
	u, err := s.Update(nuovo.ID, dto.AssetRequest{Host: "nuovo.example", Owner: "team"}, "op")
	if err != nil || u.Status != model.AssetDiscovered || u.LastSeen == nil {
		t.Fatalf("update: %+v %v", u, err)
	}
	u, err = s.Update(nuovo.ID, dto.AssetRequest{Host: "nuovo.example", Owner: "team", Status: "confirmed"}, "op")
	if err != nil || u.Status != model.AssetConfirmed {
		t.Fatalf("conferma: %+v %v", u, err)
	}
	if _, err := s.Update(nuovo.ID, dto.AssetRequest{Host: "nuovo.example", Status: "boh"}, "op"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("status non valido: %v", err)
	}

	// Filtro per stato.
	f, err := ParseFilter(func(k string) string {
		if k == "status" {
			return "excluded"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	page, err := s.List(f)
	if err != nil || page.Total != 1 || page.Items[0].Host != "cdn.example" {
		t.Fatalf("filtro: %+v %v", page, err)
	}
	if _, err := ParseFilter(func(k string) string {
		if k == "status" {
			return "x"
		}
		return ""
	}); err == nil {
		t.Fatal("status sconosciuto va rifiutato")
	}
}

func TestOsservatiLimite(t *testing.T) {
	s, db := newStore(t)
	fonte := map[string]string{}
	for i := 0; i < MaxScopertiPerRun+50; i++ {
		fonte[fmt.Sprintf("h%d.example", i)] = "x"
	}
	if _, err := s.Osservati(fonte, time.Now()); err != nil {
		t.Fatal(err)
	}
	var n int64
	db.Model(&model.AssetMeta{}).Count(&n)
	if n != MaxScopertiPerRun {
		t.Fatalf("asset = %d", n)
	}
}
