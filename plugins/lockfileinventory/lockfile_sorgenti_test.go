package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMountDir(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "worker"), 0o755)
	os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(fixture["pom.xml"]), 0o644)
	os.WriteFile(filepath.Join(dir, "worker", "poetry.lock"), []byte(fixture["poetry.lock"]), 0o644)
	fuori := filepath.Join(t.TempDir(), "Cargo.lock")
	os.WriteFile(fuori, []byte(fixture["Cargo.lock"]), 0o644)
	os.Symlink(fuori, filepath.Join(dir, "Cargo.lock"))

	out, err := esegui(t, map[string]any{"mount_dir": dir, "paths": []string{"pom.xml", "worker/poetry.lock"}, "asset": "billing-api"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ps := pacchetti(t, out)
	if len(ps) != 6 {
		t.Fatalf("pacchetti: %v", ps)
	}
	for _, p := range ps {
		if p["origin"] != origMount || p["asset"] != "billing-api" {
			t.Errorf("%v", p)
		}
	}
	somm := out.Data["summary"].(map[string]any)
	if somm["unresolved_count"] != 2 {
		t.Errorf("non risolte: %v", somm["unresolved"])
	}
	if _, err := esegui(t, map[string]any{"mount_dir": dir, "paths": []string{"Cargo.lock"}, "asset": "x"}, nil); err == nil {
		t.Error("collegamento simbolico seguito")
	}
	if _, err := esegui(t, map[string]any{"mount_dir": dir, "paths": []string{"../x/go.mod"}, "asset": "x"}, nil); err == nil {
		t.Error("percorso fuori da mount_dir accettato")
	}
}

func TestTestoEJSONDalNodoHTTP(t *testing.T) {
	out, err := esegui(t, map[string]any{"text": fixture["Gemfile.lock"], "asset": "web"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ps := pacchetti(t, out); len(ps) != 2 || ps[0]["origin"] != origRepo {
		t.Errorf("%v", ps)
	}
	// Il nodo http decodifica il JSON: arriva un oggetto.
	var corpo any
	json.Unmarshal([]byte(fixture["composer.lock"]), &corpo)
	out, err = esegui(t, map[string]any{"asset": "web"}, map[string]any{"files": corpo})
	if err != nil {
		t.Fatal(err)
	}
	if ps := pacchetti(t, out); len(ps) != 2 {
		t.Errorf("composer dal nodo http: %v", ps)
	}
	if _, err := esegui(t, map[string]any{"text": "solo testo"}, nil); err == nil {
		t.Error("formato sconosciuto accettato")
	}
	if _, err := esegui(t, map[string]any{"text": fixture["go.mod"]}, nil); err == nil {
		t.Error("testo senza asset accettato")
	}
}
