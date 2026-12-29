package assetmetasync

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"go-va-continous-scanner/model"
)

func TestLimitiEGaranzie(t *testing.T) {
	a := nuovoAmbiente(t)
	tante := make([]any, 0, 5)
	for _, h := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		tante = append(tante, map[string]any{"host": h, "owner": "x"})
	}
	// Oltre max_changes: errore e nulla scritto.
	if _, err := a.esegui(t, nelRun(), `{"fields":["owner"],"max_changes":2}`, tante); err == nil || !strings.Contains(err.Error(), "max_changes") {
		t.Fatalf("max_changes: %v", err)
	}
	if m := a.meta(t, "10.0.0.1"); m.ID != 0 || len(a.audit) != 0 {
		t.Fatalf("oltre max_changes ha scritto: %+v", m)
	}
	// In prova lo dice soltanto.
	out, err := a.esegui(t, nelRun(), `{"fields":["owner"],"max_changes":2,"dry_run":true}`, tante)
	if err != nil || out.Data[PortResult].(map[string]any)["warning"] == nil {
		t.Fatalf("prova oltre max_changes: %v %v", out.Data, err)
	}
	// Oltre max_rows.
	if _, err := a.esegui(t, nelRun(), `{"fields":["owner"],"max_rows":2}`, tante); err == nil || !strings.Contains(err.Error(), "max_rows") {
		t.Fatalf("max_rows: %v", err)
	}
	// Fuori da un run scrive solo in prova.
	if _, err := a.esegui(t, context.Background(), `{"fields":["owner"]}`, tante); err == nil {
		t.Fatal("scrittura fuori da un workflow")
	}
	if _, err := a.esegui(t, context.Background(), `{"fields":["owner"],"dry_run":true}`, tante); err != nil {
		t.Fatal(err)
	}
	// Senza audit non scrive.
	a.exec.Audit = nil
	if _, err := a.esegui(t, nelRun(), `{"fields":["owner"]}`, tante); err == nil {
		t.Fatal("scrittura senza audit")
	}
	// Un valore semplice non è una riga.
	if _, err := a.esegui(t, nelRun(), `{"fields":["owner"],"dry_run":true}`, "10.0.0.1"); err == nil {
		t.Fatal("rows semplice accettato")
	}
	// Un errore dell'archivio non porta il messaggio del database.
	a.exec.Audit = func(model.AuditEvent) {}
	a.exec.Assets = archivioRotto{}
	if _, err := a.esegui(t, nelRun(), `{"fields":["owner"]}`, tante); err == nil || strings.Contains(err.Error(), "SQL") {
		t.Fatalf("errore dell'archivio: %v", err)
	}
}

type archivioRotto struct{}

func (archivioRotto) PerHost([]string) (map[string]model.AssetMeta, error) {
	return nil, errors.New("SQL logic error: no such table")
}
func (archivioRotto) Applica([]model.AssetMeta, string, bool) error { return errors.New("SQL") }

func TestConfig(t *testing.T) {
	for _, cfg := range []string{
		`{}`,
		`{"fields":[]}`,
		`{"fields":["notes"]}`,
		`{"fields":["owner"],"sconosciuto":1}`,
		`{"fields":["owner"],"host_field":"a b"}`,
		`{"fields":["owner"],"owner_field":"a..b"}`,
		`{"fields":["owner"],"criticality_map":{"1":"urgente"}}`,
		`{"fields":["owner"],"tags_mode":"append"}`,
		`{"fields":["owner"],"max_rows":5001}`,
		`{"fields":["owner"],"max_changes":-1}`,
	} {
		if _, err := parseConfig(json.RawMessage(cfg)); err == nil {
			t.Errorf("%s accettata", cfg)
		}
	}
	imp, err := parseConfig(json.RawMessage(`{"fields":["Owner"," tags "]}`))
	if err != nil || !imp.campi["owner"] || !imp.campi["tags"] || imp.maxRighe != DefaultMaxRows || !imp.crea {
		t.Fatalf("default: %+v %v", imp, err)
	}
}
