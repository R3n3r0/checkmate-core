package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// cardTeams estrae il corpo della Adaptive Card dal messaggio.
func cardTeams(t *testing.T, b []byte) []map[string]any {
	t.Helper()
	var msg struct {
		Type        string `json:"type"`
		Attachments []struct {
			ContentType string `json:"contentType"`
			Content     struct {
				Type    string           `json:"type"`
				Version string           `json:"version"`
				Body    []map[string]any `json:"body"`
			} `json:"content"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal(b, &msg); err != nil {
		t.Fatalf("messaggio non JSON: %v", err)
	}
	if msg.Type != "message" || len(msg.Attachments) != 1 {
		t.Fatalf("busta inattesa: %s", b)
	}
	a := msg.Attachments[0]
	if a.ContentType != "application/vnd.microsoft.card.adaptive" || a.Content.Type != "AdaptiveCard" || a.Content.Version == "" {
		t.Fatalf("allegato inatteso: %+v", a)
	}
	return a.Content.Body
}

// testoCard concatena il testo di tutti i TextRun, controllando che non ci
// siano TextBlock (che interpreterebbero il Markdown).
func testoCard(t *testing.T, body []map[string]any) string {
	t.Helper()
	var righe []string
	for _, el := range body {
		if el["type"] != "RichTextBlock" {
			t.Fatalf("elemento %v: atteso solo RichTextBlock", el["type"])
		}
		var r strings.Builder
		for _, in := range el["inlines"].([]any) {
			m := in.(map[string]any)
			if m["type"] != "TextRun" {
				t.Fatalf("inline %v: atteso TextRun", m["type"])
			}
			r.WriteString(m["text"].(string))
		}
		righe = append(righe, r.String())
	}
	return strings.Join(righe, "\n")
}

func TestTeamsFinding(t *testing.T) {
	srv, corpi := ricevitore(t)
	out, err := esegui(t, `{"channel":"teams","url":"`+srv.URL+`","allow_insecure":true,"min_severity":"high"}`,
		map[string]any{"findings": findingTipo})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Data["sent"] != true || out.Data["channel"] != "teams" {
		t.Fatalf("uscite = %v", out.Data)
	}
	if len(*corpi) != 1 {
		t.Fatalf("attesa una richiesta, ne ho %d", len(*corpi))
	}
	body := cardTeams(t, (*corpi)[0])
	testo := testoCard(t, body)
	for _, atteso := range []string{
		"checkmate: 3 finding (2 critical, 1 high) su 3 asset",
		"CRITICAL 10.0.0.2 (22/tcp) — OpenSSH vulnerabile a CVE-2024-6387",
		"HIGH 10.0.0.1 (23/tcp) — Telnet aperto",
		"soglia: high · 2 sotto soglia",
	} {
		if !strings.Contains(testo, atteso) {
			t.Errorf("manca %q in:\n%s", atteso, testo)
		}
	}
	// Il titolo prende il colore del finding piu' grave.
	primo := body[0]["inlines"].([]any)[0].(map[string]any)
	if primo["color"] != "Attention" || primo["weight"] != "Bolder" {
		t.Errorf("intestazione = %v", primo)
	}
}

func TestTeamsCampiNonFidatiRestanoTesto(t *testing.T) {
	srv, corpi := ricevitore(t)
	ostile := []any{fnd("10.0.0.1", "service-banner", "tcp/80", "high", "**urgente** [clicca](http://x.invalid) <at>tutti</at>\nriga2", 80)}
	if _, err := esegui(t, `{"channel":"teams","url":"`+srv.URL+`","allow_insecure":true}`, map[string]any{"findings": ostile}); err != nil {
		t.Fatal(err)
	}
	testo := testoCard(t, cardTeams(t, (*corpi)[0]))
	// Il testo arriva intatto ma solo in TextRun (verificato da testoCard),
	// che Teams non interpreta; l'a capo diventa spazio.
	if !strings.Contains(testo, "**urgente** [clicca](http://x.invalid) <at>tutti</at> riga2") {
		t.Fatalf("testo = %s", testo)
	}
	if strings.Contains(string((*corpi)[0]), `"entities"`) {
		t.Fatal("la card non deve avere entita' di menzione")
	}
}

func TestTeamsCardTroppoGrandeSiTaglia(t *testing.T) {
	srv, corpi := ricevitore(t)
	var molti []any
	for i := 0; i < 200; i++ {
		molti = append(molti, fnd("host-"+strings.Repeat("x", 100)+string(rune('a'+i%26)), "cve", "CVE-"+strings.Repeat("9", 5)+string(rune('a'+i/26)), "high", strings.Repeat("titolo lungo ", 15), 443))
	}
	if _, err := esegui(t, `{"channel":"teams","url":"`+srv.URL+`","allow_insecure":true,"max_items":200}`, map[string]any{"findings": molti}); err != nil {
		t.Fatal(err)
	}
	b := (*corpi)[0]
	if len(b) > maxCardTeams {
		t.Fatalf("card di %d byte, oltre %d", len(b), maxCardTeams)
	}
	if !strings.Contains(testoCard(t, cardTeams(t, b)), "… e altri ") {
		t.Fatal("manca la riga degli altri")
	}
}

func TestTeamsAllarme(t *testing.T) {
	srv, corpi := ricevitore(t)
	if _, err := esegui(t, `{"channel":"teams","url":"`+srv.URL+`","allow_insecure":true}`, map[string]any{"alert": allarmeTipo}); err != nil {
		t.Fatal(err)
	}
	testo := testoCard(t, cardTeams(t, (*corpi)[0]))
	if !strings.Contains(testo, "Porte nuove (critical)") {
		t.Fatalf("testo = %s", testo)
	}
}

func TestTeamsRichiedeHTTPS(t *testing.T) {
	_, err := esegui(t, `{"channel":"teams","url":"http://teams.example.invalid/webhook/segreto"}`, map[string]any{"alert": "x"})
	if err == nil || !strings.Contains(err.Error(), "allow_insecure") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "segreto") {
		t.Fatalf("l'errore riporta la URL: %v", err)
	}
}

func TestTeamsConsegnaScartataCon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("Webhook message delivery failed with error: Microsoft Teams endpoint returned HTTP error 413"))
	}))
	defer srv.Close()
	_, err := esegui(t, `{"channel":"teams","url":"`+srv.URL+`/webhookb2/segreto","allow_insecure":true}`, map[string]any{"alert": "x"})
	if err == nil || !strings.Contains(err.Error(), "Teams ha scartato") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "segreto") {
		t.Fatalf("l'errore riporta la URL: %v", err)
	}
}
