package eol

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLeggiECache(t *testing.T) {
	f := nuovaFonte(t)
	p, err := Leggi(context.Background(), " NGINX ", 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.Slug != "nginx" || p.Origine != OrigineRete || len(p.Cicli) != 3 || p.Etichetta != "nginx" {
		t.Fatalf("%+v", p)
	}
	if c := p.Cicli[2]; c.FineSupporto != "" || c.Ultima != "" || !c.Scaduto {
		t.Errorf("data non valida e latest null: %+v", c)
	}
	// Chi chiama non modifica la cache.
	p.Cicli[0].Nome = "manomesso"

	p, err = Leggi(context.Background(), "nginx", time.Hour)
	if err != nil || p.Origine != OrigineCache || p.Cicli[0].Nome != "1.27" || f.quante("/api/v1/products/nginx") != 1 {
		t.Fatalf("attesa la cache intatta: %+v %v", p, err)
	}
}

func TestRedirectDegliAlias(t *testing.T) {
	f := nuovaFonte(t)
	p, err := Leggi(context.Background(), "linguaggio-go", 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.Slug != "go" || len(p.Alias) != 1 {
		t.Fatalf("%+v", p)
	}
	// L'alias imparato porta alla cache dello slug canonico.
	if s, _ := Normalizza("linguaggio-go"); s != "go" {
		t.Fatalf("alias non imparato: %q", s)
	}
	if _, err := Leggi(context.Background(), "linguaggio-go", 0); err != nil || f.quante("/api/v1/products/linguaggio-go") != 1 {
		t.Fatalf("attesa la cache: %v", err)
	}
	// Alias della tabella embedded: risolto senza redirect.
	if s, _ := Normalizza("golang"); s != "go" {
		t.Errorf("golang -> %q", s)
	}
	if s, _ := Normalizza("windowsserver"); s != "windows-server" {
		t.Errorf("windowsserver -> %q", s)
	}
	// Redirect fuori dalla API dei prodotti: rifiutato, e senza tabella e' un errore.
	if _, err := Leggi(context.Background(), "fuga", 0); err == nil || strings.Contains(err.Error(), f.srv.URL) {
		t.Fatalf("redirect fuori dalla API: %v", err)
	}
}

func TestSconosciutoERipieghi(t *testing.T) {
	f := nuovaFonte(t)
	if _, err := Leggi(context.Background(), "inesistente", 0); !errors.Is(err, ErrSconosciuto) {
		t.Fatalf("atteso ErrSconosciuto: %v", err)
	}

	ora := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	adesso = func() time.Time { return ora }
	t.Cleanup(func() { adesso = time.Now })
	if _, err := Leggi(context.Background(), "nginx", 0); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.guasta = true
	f.mu.Unlock()

	ora = ora.Add(48 * time.Hour)
	p, err := Leggi(context.Background(), "nginx", 0)
	if err != nil || p.Origine != OrigineCache || !strings.Contains(p.Avviso, "non aggiornati") {
		t.Fatalf("attesa la cache scaduta con avviso: %+v %v", p, err)
	}
	ora = ora.Add(31 * 24 * time.Hour)
	p, err = Leggi(context.Background(), "nginx", 0)
	if err != nil || p.Origine != OrigineSnapshot || !strings.Contains(p.Avviso, "tabella embedded") || len(p.Cicli) < 10 {
		t.Fatalf("attesa la tabella embedded: %+v %v", p, err)
	}
	// Fuori dalla tabella e con la fonte giu': errore, mai "supportato".
	if _, err := Leggi(context.Background(), "prodotto-raro", 0); err == nil || errors.Is(err, ErrSconosciuto) {
		t.Fatalf("atteso errore di disponibilita': %v", err)
	}
}

func TestNetguard(t *testing.T) {
	Azzera()
	t.Setenv(EnvURL, "http://169.254.169.254/api/v1")
	p, err := Leggi(context.Background(), "nginx", 0)
	if err != nil || p.Origine != OrigineSnapshot || !strings.Contains(p.Avviso, "bloccata") {
		t.Fatalf("i metadata cloud vanno bloccati: %+v %v", p, err)
	}
}
