package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

// reach non ha una funzione di validazione: Execute tratta come http ogni modo
// sconosciuto. Gli esempi devono comunque usare solo i valori dello schema.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, reach{}.Manifest(), func(c config) error {
		switch c.Modo {
		case "", "http", "tcp", "dns":
		default:
			return fmt.Errorf("modo %q non previsto", c.Modo)
		}
		if c.Porta < 0 || c.Porta > 65535 {
			return fmt.Errorf("porta %d fuori scala", c.Porta)
		}
		for _, s := range c.StatusAttesi {
			if s < 100 || s > 599 {
				return fmt.Errorf("status %d non HTTP", s)
			}
		}
		return nil
	})
}

func esegui(t *testing.T, cfg string, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := reach{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(cfg), Data: dati,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func TestReachHTTPRaggiungibile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	out := esegui(t, `{"target":"`+srv.URL+`","mode":"http"}`, nil)
	res := out.Data["result"].(map[string]any)
	if res["reachable"] != true {
		t.Fatalf("doveva risultare raggiungibile: %v", res)
	}
	if res["status"] != 200 {
		t.Errorf("status = %v", res["status"])
	}
	// Il ramo "up" si accende, quello "down" no: e' cosi' che il flow si
	// biforca senza un nodo di condizione.
	if _, c := out.Data["up"]; !c {
		t.Error("la porta up doveva emettere")
	}
	if _, c := out.Data["down"]; c {
		t.Error("la porta down non doveva emettere")
	}
}

func TestReachStatusNonAtteso(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	// Senza status attesi, un 500 vuol dire comunque "il dominio risponde".
	out := esegui(t, `{"target":"`+srv.URL+`"}`, nil)
	if out.Data["result"].(map[string]any)["reachable"] != true {
		t.Error("senza expect_status un 500 e' comunque raggiungibile")
	}

	// Con status attesi, no.
	out = esegui(t, `{"target":"`+srv.URL+`","expect_status":[200,204]}`, nil)
	res := out.Data["result"].(map[string]any)
	if res["reachable"] != false {
		t.Fatalf("500 non e' fra gli attesi: %v", res)
	}
	if _, c := out.Data["down"]; !c {
		t.Error("la porta down doveva emettere")
	}
	if !strings.Contains(res["detail"].(string), "500") {
		t.Errorf("il dettaglio deve dire cosa non andava: %v", res["detail"])
	}
}

// Un dominio irraggiungibile NON e' un guasto del nodo: e' il risultato. Se il
// nodo fallisse, il flow non potrebbe reagire al problema.
func TestReachDominioInesistenteNonFallisce(t *testing.T) {
	out := esegui(t, `{"target":"host-che-non-esiste.invalid","timeout_ms":3000}`, nil)
	res := out.Data["result"].(map[string]any)
	if res["reachable"] != false {
		t.Fatalf("doveva risultare irraggiungibile: %v", res)
	}
	if res["detail"] == "" {
		t.Error("serve un dettaglio che spieghi perche'")
	}
	if _, c := out.Data["down"]; !c {
		t.Error("la porta down doveva emettere")
	}
}

// Il dominio puo' arrivare da un nodo a monte, tipicamente una riga di CSV.
func TestReachTargetDalDato(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	out := esegui(t, `{"target_path":"url"}`, map[string]any{
		"target": map[string]any{"url": srv.URL, "nota": "test"},
	})
	if out.Data["result"].(map[string]any)["reachable"] != true {
		t.Fatalf("target non risolto dal dato: %v", out.Data)
	}
}

func TestReachTargetMancante(t *testing.T) {
	_, err := reach{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(`{}`)})
	if err == nil {
		t.Fatal("senza dominio il nodo deve fallire: e' un errore di configurazione, non un esito")
	}
}

func TestReachRender(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	out := esegui(t, `{"target":"`+srv.URL+`"}`, nil)
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(out.Render, &r); err != nil {
		t.Fatalf("render non JSON: %v", err)
	}
	if len(r.Rows) != 1 {
		t.Fatalf("righe = %d", len(r.Rows))
	}
	for _, col := range []string{"target", "reachable", "status", "latency_ms", "detail"} {
		if _, c := r.Rows[0][col]; !c {
			t.Errorf("manca la colonna %q dichiarata nel manifest", col)
		}
	}
}
