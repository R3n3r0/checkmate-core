package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func esegui(t *testing.T, cfg string, dati map[string]any) (plugincontract.Output, error) {
	t.Helper()
	return notify{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(cfg), Data: dati,
	})
}

var allarmeTipo = map[string]any{
	"title": "Porte nuove", "severity": "critical",
	"summary": "3 porte nuove su 10.0.0.1", "fingerprint": "abc123",
	"details": map[string]any{"host": "10.0.0.1"},
}

func TestNotifyWebhook(t *testing.T) {
	var corpo []byte
	var ct, extra string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		corpo, _ = io.ReadAll(r.Body)
		ct = r.Header.Get("Content-Type")
		extra = r.Header.Get("X-Token")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	out, err := esegui(t, `{"channel":"webhook","url":"`+srv.URL+`","headers":{"X-Token":"segreto"}}`,
		map[string]any{"alert": allarmeTipo})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Data["sent"] != true || out.Data["channel"] != "webhook" {
		t.Errorf("uscite = %v", out.Data)
	}
	if ct != "application/json" {
		t.Errorf("content-type = %q", ct)
	}
	if extra != "segreto" {
		t.Errorf("gli header aggiuntivi non sono stati inviati: %q", extra)
	}
	var got map[string]any
	if err := json.Unmarshal(corpo, &got); err != nil {
		t.Fatalf("corpo non JSON: %v (%s)", err, corpo)
	}
	if got["severity"] != "critical" || got["fingerprint"] != "abc123" {
		t.Errorf("corpo = %v", got)
	}
	if got["details"] == nil {
		t.Errorf("i dettagli devono arrivare al destinatario")
	}
}

func TestNotifySlackFormato(t *testing.T) {
	var corpo []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		corpo, _ = io.ReadAll(r.Body)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	if _, err := esegui(t, `{"channel":"slack","url":"`+srv.URL+`"}`, map[string]any{"alert": allarmeTipo}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(corpo, &got); err != nil {
		t.Fatalf("corpo non JSON: %v", err)
	}
	// Slack accetta un solo campo obbligatorio: text. Deve contenere severita',
	// titolo e sommario, altrimenti il messaggio in chat e' inutile.
	testo, _ := got["text"].(string)
	for _, atteso := range []string{"Porte nuove", "critical", "3 porte nuove su 10.0.0.1", ":rotating_light:"} {
		if !strings.Contains(testo, atteso) {
			t.Errorf("il messaggio Slack non contiene %q: %q", atteso, testo)
		}
	}
}

// Un destinatario che rifiuta deve far fallire il nodo: una notifica persa in
// silenzio e' peggio di nessuna notifica.
func TestNotifyStatusDiErroreFallisce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no_service", http.StatusNotFound)
	}))
	defer srv.Close()

	_, err := esegui(t, `{"channel":"slack","url":"`+srv.URL+`"}`, map[string]any{"alert": allarmeTipo})
	if err == nil {
		t.Fatal("il nodo doveva fallire su 404")
	}
	if !strings.Contains(err.Error(), "no_service") {
		t.Errorf("l'errore deve riportare la risposta del destinatario, ho %v", err)
	}
}

// Il segreto si passa per nome di variabile: la config del nodo finisce nel
// database e a schermo, la URL di un incoming webhook no.
func TestNotifyURLDaVariabileDAmbiente(t *testing.T) {
	visto := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visto <- struct{}{}
	}))
	defer srv.Close()
	t.Setenv("TEST_HOOK_URL", srv.URL)

	if _, err := esegui(t, `{"channel":"webhook","url_env":"TEST_HOOK_URL","url":"http://127.0.0.1:1"}`,
		map[string]any{"alert": allarmeTipo}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	select {
	case <-visto:
	default:
		t.Fatal("la variabile d'ambiente deve vincere sulla url scritta in config")
	}
}

// Una variabile indicata ma vuota non deve far ripiegare sulla url in chiaro:
// l'utente crede di aver spostato il segreto fuori dalla config.
func TestNotifyVariabileVuotaFallisce(t *testing.T) {
	t.Setenv("TEST_HOOK_VUOTO", "")
	_, err := esegui(t, `{"channel":"webhook","url_env":"TEST_HOOK_VUOTO","url":"http://esempio.invalid/"}`,
		map[string]any{"alert": allarmeTipo})
	if err == nil || !strings.Contains(err.Error(), "TEST_HOOK_VUOTO") {
		t.Fatalf("atteso un errore che nomini la variabile, ho %v", err)
	}
}

// Un testo semplice (da template) deve essere accettato senza adattatori.
func TestNotifyAccettaTestoSemplice(t *testing.T) {
	var corpo []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		corpo, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()

	if _, err := esegui(t, `{"channel":"webhook","url":"`+srv.URL+`"}`,
		map[string]any{"alert": "scansione completata, 2 host irraggiungibili"}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var got map[string]any
	_ = json.Unmarshal(corpo, &got)
	if got["summary"] != "scansione completata, 2 host irraggiungibili" {
		t.Errorf("corpo = %v", got)
	}
}

func TestNotifyCanaleSconosciuto(t *testing.T) {
	_, err := esegui(t, `{"channel":"piccione"}`, map[string]any{"alert": allarmeTipo})
	if err == nil || !strings.Contains(err.Error(), "piccione") {
		t.Fatalf("atteso errore sul canale, ho %v", err)
	}
}

func TestNotifySenzaDato(t *testing.T) {
	if _, err := esegui(t, `{"channel":"webhook","url":"http://x/"}`, nil); err == nil {
		t.Fatal("senza allarme in ingresso il nodo deve fallire")
	}
}
