package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestServerEsposto(t *testing.T) {
	s := &serverFinto{client: true, scarto: 250 * time.Millisecond, stratum: 2, refid: [4]byte{192, 0, 2, 1},
		readvar: datiReadvar, frammAt: 60, monlist: 3, estraneo: true}
	porta := avvia(t, s)
	out, err := esegui(t, cfg(porta, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, ok := findings(t, out)
	if !ok || len(fs) != 2 {
		t.Fatalf("findings: %v %v", fs, ok)
	}
	f6 := fs["mode6-readvar"]
	if f6 == nil || f6["severity"] != "low" {
		t.Fatalf("mode6: %v", f6)
	}
	ev := f6["evidence"].(map[string]any)
	if ev["version"] != "ntpd 4.2.6p5@1.2349-o Fri Apr 13 2018" || ev["system"] != "Linux/3.10.0-1160.el7.x86_64" || ev["processor"] != "x86_64" || ev["variables"] != float64(12) {
		t.Errorf("evidence mode6 (frammenti riassemblati?): %v", ev)
	}
	f7 := fs["mode7-monlist"]
	if f7 == nil || f7["severity"] != "high" {
		t.Fatalf("mode7: %v", f7)
	}
	ev7 := f7["evidence"].(map[string]any)
	if ev7["packets"] != float64(3) || ev7["entries"] != float64(18) || ev7["amplification"].(float64) < 20 {
		t.Errorf("evidence monlist: %v", ev7)
	}
	c := out.Data["result"].(map[string]any)["client"].(map[string]any)
	if c["stratum"] != float64(2) || c["refid"] != "192.0.2.1" || c["root_delay_ms"] != float64(500) {
		t.Errorf("client: %v", c)
	}
	if off := c["offset_ms"].(float64); off < 200 || off > 300 {
		t.Errorf("offset %v ms, attesi circa 250", off)
	}
	if n := s.conta(7); n != 1 {
		t.Errorf("richieste monlist %d: deve essere una sola", n)
	}
	var rr map[string][]map[string]any
	if err := json.Unmarshal(out.Render, &rr); err != nil || len(rr["rows"]) != 3 {
		t.Errorf("render: %s", out.Render)
	}
}

func TestServerProtetto(t *testing.T) {
	s := &serverFinto{client: true, stratum: 1, refid: [4]byte{'G', 'P', 'S', 0}, errore6: true, monlist: 1, errore7: 1}
	porta := avvia(t, s)
	out, err := esegui(t, cfg(porta, map[string]any{"retries": 2}), nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, ok := findings(t, out)
	if !ok || len(fs) != 0 {
		t.Fatalf("attesa una lista vuota: %v %v", fs, ok)
	}
	res := out.Data["result"].(map[string]any)
	if res["client"].(map[string]any)["refid"] != "GPS" {
		t.Errorf("refid stratum 1: %v", res["client"])
	}
	if m := res["monlist"].(map[string]any); m["answered"] != true || m["enabled"] != false || m["error_code"] != float64(1) {
		t.Errorf("monlist: %v", m)
	}
	if n := s.conta(7); n != 1 {
		t.Errorf("monlist ritentata: %d richieste", n)
	}
}

// Solo la query client risponde: mode 6 e 7 tacciono, come con
// "restrict default noquery". Il controllo e' fatto: lista vuota.
func TestSoloClient(t *testing.T) {
	s := &serverFinto{client: true, stratum: 3}
	porta := avvia(t, s)
	out, err := esegui(t, cfg(porta, map[string]any{"retries": 1}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if fs, ok := findings(t, out); !ok || len(fs) != 0 {
		t.Fatalf("attesa una lista vuota: %v %v", fs, ok)
	}
	if s.conta(6) != 2 || s.conta(7) != 1 {
		t.Errorf("richieste mode6 %d (attese 2), mode7 %d (attesa 1)", s.conta(6), s.conta(7))
	}
}

func TestKissODeath(t *testing.T) {
	s := &serverFinto{client: true, stratum: 0, refid: [4]byte{'R', 'A', 'T', 'E'}}
	porta := avvia(t, s)
	out, err := esegui(t, cfg(porta, map[string]any{"skip_mode6": true, "skip_monlist": true}), nil)
	if err != nil {
		t.Fatal(err)
	}
	res := out.Data["result"].(map[string]any)
	if res["client"].(map[string]any)["kiss_code"] != "RATE" {
		t.Errorf("kiss: %v", res["client"])
	}
	if _, c := res["mode6"]; c {
		t.Error("mode6 eseguito con skip_mode6")
	}
	if s.conta(6)+s.conta(7) != 0 {
		t.Error("richieste di controllo con skip")
	}
}

func TestSilenzio(t *testing.T) {
	s := &serverFinto{}
	porta := avvia(t, s)
	out, err := esegui(t, cfg(porta, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findings(t, out); ok {
		t.Fatal("findings senza alcuna risposta")
	}
	out, err = esegui(t, cfg(porta, map[string]any{"assume_clean_on_silence": true}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if fs, ok := findings(t, out); !ok || len(fs) != 0 {
		t.Fatalf("con assume_clean_on_silence attesa una lista vuota: %v", fs)
	}
}

// La lettura della monlist si ferma al tetto anche se il server continua.
func TestMonlistLimitata(t *testing.T) {
	s := &serverFinto{monlist: 100}
	porta := avvia(t, s)
	out, err := esegui(t, cfg(porta, map[string]any{"skip_mode6": true}), nil)
	if err != nil {
		t.Fatal(err)
	}
	m := out.Data["result"].(map[string]any)["monlist"].(map[string]any)
	if m["packets"].(float64) > maxPacchetti7 || m["bytes"].(float64) > maxByte7+maxPacchetto || m["truncated"] != true {
		t.Errorf("monlist non limitata: %v", m)
	}
	if fs, _ := findings(t, out); fs["mode7-monlist"] == nil {
		t.Error("finding monlist atteso")
	}
}
