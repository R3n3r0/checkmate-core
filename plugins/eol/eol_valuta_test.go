package eol

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestValidazione(t *testing.T) {
	for _, s := range []string{"", "../etc", "nginx/1", "a b", strings.Repeat("a", 70), "-x"} {
		if _, err := Normalizza(s); err == nil {
			t.Errorf("%q: atteso errore", s)
		}
	}
	if _, err := Leggi(context.Background(), "nginx", time.Second); err == nil {
		t.Error("TTL troppo corto")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	nuovaFonte(t)
	if _, err := Leggi(ctx, "nginx", 0); !errors.Is(err, context.Canceled) {
		t.Errorf("contesto annullato: %v", err)
	}
	if _, err := Interpreta([]byte(`{"result":{"name":"<x>"}}`)); err == nil {
		t.Error("nome non valido")
	}
}

func TestCicloPerEValuta(t *testing.T) {
	ws, err := Interpreta([]byte(windowsJSON))
	if err != nil {
		t.Fatal(err)
	}
	ng, _ := Interpreta([]byte(nginxJSON))
	ora := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	casi := []struct {
		p        *Prodotto
		versione string
		ciclo    string
		fuori    bool
		giorni   int
		estesa   bool
	}{
		{ng, "1.27.3", "1.27", true, 520, false},
		{ng, "v1.26", "1.26", true, 582, false},
		{ng, "1.2.9", "1.2", true, 0, false}, // isEol senza data
		{ws, "2025", "2025", false, 0, false},
		{ws, "2012-r2", "2012-r2", true, 1143, false}, // ESU finite il 2026-10-13
		{ws, "2012", "2012", true, 1143, false},
	}
	for _, c := range casi {
		e, ok := c.p.Valuta(c.versione, ora)
		if !ok || e.Ciclo.Nome != c.ciclo || e.FuoriSupporto != c.fuori || e.GiorniOltre != c.giorni || e.SoloEstesa != c.estesa {
			t.Errorf("%s %s: %+v %v", c.p.Slug, c.versione, e, ok)
		}
	}
	// Prima della fine delle ESU: fuori supporto ordinario, coperto dall'esteso.
	if e, _ := ws.Valuta("2012-r2", time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)); !e.FuoriSupporto || !e.SoloEstesa {
		t.Errorf("ESU: %+v", e)
	}
	for _, v := range []string{"", "1.3", "1.270", "2", "nginx"} {
		if _, ok := ng.CicloPer(v); ok {
			t.Errorf("%q non appartiene a nessun ciclo", v)
		}
	}
}

func TestTabellaEmbedded(t *testing.T) {
	nuovaFonte(t)
	nomi := ProdottiEmbedded()
	if len(nomi) < 50 {
		t.Fatalf("tabella embedded troppo piccola: %d", len(nomi))
	}
	for _, s := range []string{"windows-server", "ubuntu", "nginx", "php", "wordpress", "openssl"} {
		p, err := LeggiSnapshot(s)
		if err != nil || p.Origine != OrigineSnapshot || len(p.Cicli) == 0 || p.Letto.IsZero() {
			t.Errorf("%s: %+v %v", s, p, err)
		}
	}
	if _, err := LeggiSnapshot("prodotto-raro"); err == nil {
		t.Error("prodotto assente dalla tabella")
	}

	gz, err := ScriviSnapshot([]*Prodotto{{Slug: "nginx", Cicli: []Ciclo{{Nome: "1.27"}}, Origine: OrigineRete, Avviso: "x"}}, map[string]string{"engine-x": "nginx"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s, err := leggiSnapshot(gz)
	if err != nil || s.Alias["engine-x"] != "nginx" || s.Prodotti["nginx"].Cicli[0].Nome != "1.27" || s.Prodotti["nginx"].Avviso != "" {
		t.Fatalf("%+v %v", s, err)
	}
}
