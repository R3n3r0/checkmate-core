package main

import (
	"strings"
	"testing"
)

// Il caso tipico: porte scansionate contro un CSV di attese. Il CSV da' sempre
// stringhe, lo scanner da' numeri e liste: il confronto deve funzionare lo
// stesso, altrimenti servirebbe un adattatore per ogni colonna.
func TestExpectPorteConformi(t *testing.T) {
	reali := []any{
		map[string]any{"host": "10.0.0.1", "open": []any{443.0, 22.0}, "open_csv": "22,443"},
		map[string]any{"host": "10.0.0.2", "open": []any{80.0}, "open_csv": "80"},
	}
	attesi := []any{
		map[string]any{"host": "10.0.0.1", "porte": "443, 22"},
		map[string]any{"host": "10.0.0.2", "porte": "80"},
	}
	d := esegui(t, `{"key":"host","compare":["open_csv=porte"],"as_set":["open_csv"]}`, reali, attesi)
	if _, c := d["drift"]; c {
		t.Fatalf("nessuna differenza, drift non doveva emettere: %v", d["drift"])
	}
	if _, c := d["ok"]; !c {
		t.Error("la porta ok doveva emettere")
	}
}

// L'ordine dentro l'elenco non conta: "22,443" e "443,22" sono lo stesso
// insieme di porte. Senza as_set sarebbero due valori diversi.
func TestExpectOrdineIrrilevanteSoloComeInsieme(t *testing.T) {
	reali := []any{map[string]any{"host": "h", "open_csv": "443,22"}}
	attesi := []any{map[string]any{"host": "h", "porte": "22,443"}}

	d := esegui(t, `{"key":"host","compare":["open_csv=porte"],"as_set":["open_csv"]}`, reali, attesi)
	if _, c := d["drift"]; c {
		t.Error("con as_set l'ordine non deve contare")
	}
	d = esegui(t, `{"key":"host","compare":["open_csv=porte"]}`, reali, attesi)
	if _, c := d["drift"]; !c {
		t.Error("senza as_set il confronto e' testuale, quindi diverso")
	}
}

func TestExpectDifferenzaRilevata(t *testing.T) {
	reali := []any{map[string]any{"host": "10.0.0.1", "open_csv": "22,443,3306"}}
	attesi := []any{map[string]any{"host": "10.0.0.1", "porte": "22,443"}}

	d := esegui(t, `{"key":"host","compare":["open_csv=porte"],"as_set":["open_csv"]}`, reali, attesi)
	drift, c := d["drift"].(map[string]any)
	if !c {
		t.Fatalf("la differenza doveva emettere drift: %v", d)
	}
	if drift["count"] != 1 {
		t.Errorf("count = %v", drift["count"])
	}
	s := drift["summary"].(string)
	if !strings.Contains(s, "10.0.0.1") || !strings.Contains(s, "3306") {
		t.Errorf("il riassunto deve dire chi e cosa: %q", s)
	}
	if _, c := d["ok"]; c {
		t.Error("ok non doveva emettere")
	}
}

// Un host atteso e mai scansionato e un host comparso dal nulla sono entrambi
// notizie: il secondo soprattutto.
func TestExpectMancantiEdExtra(t *testing.T) {
	reali := []any{map[string]any{"host": "nuovo", "open_csv": "22"}}
	attesi := []any{map[string]any{"host": "previsto", "porte": "22"}}

	d := esegui(t, `{"key":"host","compare":["open_csv=porte"]}`, reali, attesi)
	drift := d["drift"].(map[string]any)
	if drift["count"] != 2 {
		t.Fatalf("attese 2 differenze (uno mancante, uno non previsto), ho %v", drift["count"])
	}
	esiti := map[string]bool{}
	for _, x := range drift["differences"].([]map[string]any) {
		esiti[x["esito"].(string)] = true
	}
	if !esiti["mancante"] || !esiti["non previsto"] {
		t.Errorf("esiti = %v", esiti)
	}

	// Ignorandoli, tutto torna conforme.
	d = esegui(t, `{"key":"host","compare":["open_csv=porte"],"ignore_missing":true,"ignore_extra":true}`, reali, attesi)
	if _, c := d["drift"]; c {
		t.Error("con ignore_missing e ignore_extra non ci sono differenze")
	}
}

// Il caso raggiungibilita': un booleano prodotto dal plugin contro la stringa
// "true" del CSV.
func TestExpectRaggiungibilita(t *testing.T) {
	reali := []any{
		map[string]any{"target": "a.it", "reachable": true, "status": 200.0},
		map[string]any{"target": "b.it", "reachable": false, "status": 0.0},
	}
	attesi := []any{
		map[string]any{"dominio": "a.it", "atteso": "true"},
		map[string]any{"dominio": "b.it", "atteso": "true"},
	}
	d := esegui(t, `{"key":"target","expected_key":"dominio","compare":["reachable=atteso"]}`, reali, attesi)
	drift, c := d["drift"].(map[string]any)
	if !c {
		t.Fatalf("b.it non e' raggiungibile ma era atteso: %v", d)
	}
	if drift["count"] != 1 {
		t.Fatalf("count = %v, attesa 1 sola differenza", drift["count"])
	}
	if !strings.Contains(drift["summary"].(string), "b.it") {
		t.Errorf("summary = %v", drift["summary"])
	}
}
