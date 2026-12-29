package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestSpecURLAltroHost(t *testing.T) {
	_, err := apisurface{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(`{"url":"https://a.example.com","spec_url":"https://evil.example/openapi.json"}`)})
	if err == nil || !strings.Contains(err.Error(), "stesso host") {
		t.Errorf("errore atteso, ottenuto %v", err)
	}
}

func TestConfigRifiutata(t *testing.T) {
	for _, c := range []string{
		`{"url":"https://a.example.com","sconosciuto":1}`,
		`{"url":"https://a.example.com","max_probes":1000}`,
		`{"url":"https://a.example.com","max_operations":-1}`,
		`{"url":"https://a.example.com","timeout_ms":999999}`,
		`{"url":"https://a.example.com","spec_paths":["openapi.json"]}`,
		`{"url":"https://a.example.com","spec_paths":["/../etc/passwd"]}`,
		`{"url":"https://a.example.com","graphql_paths":["/graphql?x=1"]}`,
		`{"url":"ftp://a.example.com"}`,
		`{}`,
	} {
		if _, err := (apisurface{}).Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(c)}); err == nil {
			t.Errorf("config accettata: %s", c)
		}
	}
}

func TestErroriSenzaCredenziali(t *testing.T) {
	_, err := apisurface{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(`{"url":"gopher://utente:segreto@a.example.com/x?token=abc"}`)})
	if err == nil || strings.Contains(err.Error(), "segreto") || strings.Contains(err.Error(), "abc") {
		t.Errorf("errore: %v", err)
	}
}

func TestAnnullato(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (apisurface{}).Execute(ctx, plugincontract.Input{Config: json.RawMessage(`{"url":"https://a.example.com"}`)}); err == nil {
		t.Error("esecuzione annullata senza errore")
	}
}

func TestValutaServer(t *testing.T) {
	spec, _ := NormalizzaURL("https://api.example.com/docs/openapi.json")
	srv := valutaServer([]string{"/v2", "https://{region}.api.example.com", "https://API.example.com/base/"}, spec, "api.example.com")
	if !srv[0].Relativo || !srv[0].InScope || srv[0].Path != "/v2" {
		t.Errorf("relativo: %+v", srv[0])
	}
	if srv[1].InScope || srv[1].Host != "x.api.example.com" {
		t.Errorf("variabile: %+v", srv[1])
	}
	if !srv[2].InScope || srv[2].Path != "/base" {
		t.Errorf("maiuscole: %+v", srv[2])
	}
}

func TestEsempiDelManifest(t *testing.T) {
	manifestcheck.Esempi(t, apisurface{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(raw)
		if err != nil {
			return err
		}
		// Senza bersaglio: il controllo dello stesso host di spec_url si
		// salta, gli altri valgono.
		_, err = valida(cfg, nil)
		return err
	})
}
