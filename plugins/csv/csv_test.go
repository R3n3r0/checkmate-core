package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

const tabella = "host,porte\n10.0.0.1,\"22,443\"\n10.0.0.2,80\n"

func esegui(t *testing.T, cfg string, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := csvPlugin{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(cfg), Data: dati,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

// Modo iterate (default): le righe escono in Items e l'engine esegue il
// sottografo a valle una volta per riga.
func TestCsvIterate(t *testing.T) {
	out := esegui(t, `{"text":`+quota(tabella)+`}`, nil)
	if len(out.Items) != 2 {
		t.Fatalf("Items = %d, attese 2 righe", len(out.Items))
	}
	if out.ItemsPort != "out" {
		t.Errorf("ItemsPort = %q", out.ItemsPort)
	}
	riga := out.Items[0].(map[string]any)
	if riga["host"] != "10.0.0.1" || riga["porte"] != "22,443" {
		t.Errorf("prima riga = %v", riga)
	}
	// In modo iterate NON c'e' la tabella su out: a valle arriva l'elemento.
	if _, c := out.Data["out"]; c {
		t.Error("in modo iterate la porta out la riempie l'engine, non il plugin")
	}
}

// Modo table: la tabella intera in un colpo. Serve al CSV degli attesi, che e'
// il termine di paragone di un confronto unico e non un elenco di lavori.
func TestCsvTable(t *testing.T) {
	out := esegui(t, `{"text":`+quota(tabella)+`,"mode":"table"}`, nil)
	if len(out.Items) != 0 {
		t.Fatalf("in modo table non si itera: Items = %d", len(out.Items))
	}
	righe, c := out.Data["out"].([]any)
	if !c {
		t.Fatalf("out = %T, attesa una lista", out.Data["out"])
	}
	if len(righe) != 2 {
		t.Fatalf("righe = %d", len(righe))
	}
	if righe[1].(map[string]any)["porte"] != "80" {
		t.Errorf("seconda riga = %v", righe[1])
	}
	if out.Data["conteggio"] != 2 {
		t.Errorf("conteggio = %v", out.Data["conteggio"])
	}
}

func TestCsvModoSconosciuto(t *testing.T) {
	_, err := csvPlugin{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"text":` + quota(tabella) + `,"mode":"tavola"}`),
	})
	if err == nil || !strings.Contains(err.Error(), "tavola") {
		t.Fatalf("atteso un errore sul modo, ho %v", err)
	}
}

func TestCsvDaNodoAMonte(t *testing.T) {
	out := esegui(t, `{"mode":"table"}`, map[string]any{"in": tabella})
	if len(out.Data["out"].([]any)) != 2 {
		t.Fatalf("il CSV deve poter arrivare da monte: %v", out.Data)
	}
}

func TestCsvSeparatoreEIntestazione(t *testing.T) {
	out := esegui(t, `{"text":"a;b\n1;2\n","separator":";","mode":"table"}`, nil)
	riga := out.Data["out"].([]any)[0].(map[string]any)
	if riga["a"] != "1" || riga["b"] != "2" {
		t.Errorf("riga = %v", riga)
	}

	out = esegui(t, `{"text":"1,2\n","no_header":true,"mode":"table"}`, nil)
	riga = out.Data["out"].([]any)[0].(map[string]any)
	if riga["col0"] != "1" || riga["col1"] != "2" {
		t.Errorf("senza intestazione i campi si chiamano col0, col1: %v", riga)
	}
}

func TestCsvNumeri(t *testing.T) {
	out := esegui(t, `{"text":"n\n42\n","parse_numbers":true,"mode":"table"}`, nil)
	if got := out.Data["out"].([]any)[0].(map[string]any)["n"]; got != 42.0 {
		t.Errorf("n = %#v, atteso 42 numerico", got)
	}
}

func TestCsvVuoto(t *testing.T) {
	if _, err := (csvPlugin{}).Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"text":"   "}`),
	}); err == nil {
		t.Fatal("un CSV vuoto deve dare errore, non zero righe silenziose")
	}
}

func quota(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
