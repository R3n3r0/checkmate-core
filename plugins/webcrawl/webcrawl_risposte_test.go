package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestManifestSchemaValido(t *testing.T) {
	if !json.Valid(webcrawl{}.Manifest().ConfigSchema) {
		t.Fatal("ConfigSchema del manifest non e' JSON valido")
	}
}

// risposteDi estrae la porta responses come lista di mappe (vuota se assente).
func risposteDi(out map[string]any) []map[string]any {
	raw, ok := out["responses"].([]any)
	if !ok {
		return nil
	}
	var r []map[string]any
	for _, e := range raw {
		r = append(r, e.(map[string]any))
	}
	return r
}

func TestRisposteSpenteDiDefault(t *testing.T) {
	srv, _ := sito(t, "", 404)
	out := esegui(t, `{"url":"`+srv.URL+`/","max_pages":3,"delay_ms":0}`, nil)
	if _, presente := out.Data["responses"]; presente {
		t.Fatal("la porta responses non deve esistere senza emit_responses")
	}
}

func TestRisposteAccese(t *testing.T) {
	srv, _ := sito(t, "", 404)
	out := esegui(t, `{"url":"`+srv.URL+`/","max_pages":5,"delay_ms":0,"emit_responses":true}`, nil)
	risposte := risposteDi(out.Data)
	if len(risposte) == 0 {
		t.Fatal("responses vuota con emit_responses attivo")
	}
	// La home: status 200, header Content-Type, corpo non vuoto.
	var home map[string]any
	for _, r := range risposte {
		if u, _ := r["url"].(string); strings.HasSuffix(u, "/") && home == nil {
			home = r
		}
	}
	if home == nil {
		t.Fatalf("home assente fra le risposte: %v", risposte)
	}
	if st, _ := home["status"].(float64); st != 200 {
		t.Fatalf("status home = %v, voluto 200", home["status"])
	}
	if corpo, _ := home["body"].(string); corpo == "" {
		t.Fatal("corpo della home vuoto")
	}
	hdr, ok := home["headers"].(map[string]any)
	if !ok || hdr["Content-Type"] == nil {
		t.Fatalf("header Content-Type assente: %v", home["headers"])
	}
}

func TestRisposteRispettaMax(t *testing.T) {
	srv, _ := sito(t, "", 404)
	out := esegui(t, `{"url":"`+srv.URL+`/","max_pages":10,"delay_ms":0,"emit_responses":true,"max_responses":2}`, nil)
	if n := len(risposteDi(out.Data)); n > 2 {
		t.Fatalf("max_responses non rispettato: %d risposte", n)
	}
}

func TestMaxRisposteFuoriScala(t *testing.T) {
	_, err := valida(config{MaxRisposte: 99999})
	if err == nil {
		t.Fatal("max_responses fuori scala deve dare errore")
	}
}
