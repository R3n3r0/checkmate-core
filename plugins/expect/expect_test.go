package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

// Gli esempi passano dagli stessi controlli di Execute sulla config: colonna
// chiave presente e confronti interpretabili.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, expect{}.Manifest(), func(c config) error {
		if strings.TrimSpace(c.Chiave) == "" {
			return errors.New("colonna chiave mancante")
		}
		_, err := parseConfronti(c.Confronta)
		return err
	})
}

func esegui(t *testing.T, cfg string, reali, attesi any) map[string]any {
	t.Helper()
	out, err := expect{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(cfg),
		Data:   map[string]any{"actual": reali, "expected": attesi},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out.Data
}

// Il report esce sempre, anche quando tutto e' conforme: serve a documentare
// l'esecuzione, non solo a segnalare i guai.
func TestExpectReportSempre(t *testing.T) {
	reali := []any{map[string]any{"host": "h", "v": "1"}}
	attesi := []any{map[string]any{"host": "h", "v": "1"}}
	d := esegui(t, `{"key":"host","compare":["v"]}`, reali, attesi)
	rep, c := d["report"].(map[string]any)
	if !c {
		t.Fatal("report mancante")
	}
	if rep["differenze"] != 0 || rep["confrontate"] != 1 {
		t.Errorf("report = %v", rep)
	}
	if len(rep["rows"].([]map[string]any)) != 1 {
		t.Errorf("righe = %v", rep["rows"])
	}
}

// Due esecuzioni sullo stesso dato devono dare lo stesso report: se l'ordine
// cambiasse, l'impronta dell'allarme a valle cambierebbe a ogni giro e ogni
// esecuzione sembrerebbe un problema nuovo.
func TestExpectOrdineDeterministico(t *testing.T) {
	reali := []any{}
	attesi := []any{}
	for _, h := range []string{"z", "a", "m", "b", "q", "c", "x"} {
		reali = append(reali, map[string]any{"host": h, "v": h})
		attesi = append(attesi, map[string]any{"host": h, "v": "diverso"})
	}
	var primo string
	for i := 0; i < 15; i++ {
		d := esegui(t, `{"key":"host","compare":["v"]}`, reali, attesi)
		b, _ := json.Marshal(d["report"])
		if i == 0 {
			primo = string(b)
			continue
		}
		if string(b) != primo {
			t.Fatalf("report non deterministico:\n%s\n%s", primo, b)
		}
	}
}

func TestExpectUnSoloOggetto(t *testing.T) {
	d := esegui(t, `{"key":"host","compare":["v"]}`,
		map[string]any{"host": "h", "v": "1"},
		map[string]any{"host": "h", "v": "1"})
	if _, c := d["ok"]; !c {
		t.Fatalf("un oggetto solo (nessun ciclo a monte) deve funzionare: %v", d)
	}
}

func TestExpectSenzaMaiuscole(t *testing.T) {
	reali := []any{map[string]any{"host": "ESEMPIO.IT", "v": "SI"}}
	attesi := []any{map[string]any{"host": "esempio.it", "v": "si"}}

	if _, c := esegui(t, `{"key":"host","compare":["v"]}`, reali, attesi)["drift"]; !c {
		t.Error("senza case_insensitive le chiavi non combaciano")
	}
	if _, c := esegui(t, `{"key":"host","compare":["v"],"case_insensitive":true}`, reali, attesi)["drift"]; c {
		t.Error("con case_insensitive devono combaciare")
	}
}
