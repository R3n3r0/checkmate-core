package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// conEvento è un finding come lo emette finding-events.
func conEvento(f map[string]any, evento, owner string) map[string]any {
	f["event"], f["owner"], f["tags"], f["criticality"] = evento, owner, []any{"dmz"}, "high"
	return f
}

// I finding risolti hanno un titolo e righe diversi: il messaggio annuncia
// che sono chiusi, non li presenta come problemi.
func TestFindingRisolti(t *testing.T) {
	risolti := []any{
		conEvento(fnd("10.0.0.1", "open-port", "tcp/23", "high", "Telnet aperto", 23), "resolved", "team-web"),
		conEvento(fnd("10.0.0.2", "cve", "CVE-1", "critical", "CVE corretta", 0), "resolved", ""),
	}

	srv, corpi := ricevitore(t)
	if _, err := esegui(t, `{"channel":"slack","url":"`+srv.URL+`"}`, map[string]any{"findings": risolti}); err != nil {
		t.Fatal(err)
	}
	var slack struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal((*corpi)[0], &slack); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(slack.Text, ":white_check_mark: *checkmate: 2 finding risolti (1 critical, 1 high) su 2 asset*") ||
		!strings.Contains(slack.Text, ":white_check_mark: *risolto* _(high)_ 10.0.0.1 (23/tcp) — Telnet aperto") ||
		strings.Contains(slack.Text, ":rotating_light:") {
		t.Fatalf("slack = %s", slack.Text)
	}

	// Insieme a un nuovo: il sommario dice quanti sono risolti, il webhook
	// porta evento e metadati dell'host.
	misti := append([]any{conEvento(fnd("10.0.0.3", "open-port", "tcp/21", "medium", "FTP aperto", 21), "new", "team-web")}, risolti...)
	if _, err := esegui(t, `{"channel":"webhook","url":"`+srv.URL+`"}`, map[string]any{"findings": misti}); err != nil {
		t.Fatal(err)
	}
	var web struct {
		Summary  string           `json:"summary"`
		Resolved int              `json:"resolved"`
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal((*corpi)[1], &web); err != nil {
		t.Fatal(err)
	}
	if web.Summary != "checkmate: 3 finding (1 critical, 1 high, 1 medium) su 3 asset, di cui 2 risolti" || web.Resolved != 2 {
		t.Fatalf("webhook = %+v", web)
	}
	for _, f := range web.Findings {
		if f["event"] == nil || f["criticality"] != "high" {
			t.Fatalf("voce senza evento o criticità: %v", f)
		}
		if f["key"] == "tcp/23" && f["owner"] != "team-web" {
			t.Fatalf("owner perso: %v", f)
		}
	}

	// Email: l'oggetto comincia con [RISOLTO], il corpo marca le righe.
	r, err := costruisciRapporto(risolti, "info", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	msg := string(messaggioEmail(config{Da: "a@example.com", A: []string{"b@example.com"}}, allarmeDaRapporto(r), nil))
	if !strings.Contains(msg, "[RISOLTO] checkmate: 2 finding risolti") || !strings.Contains(msg, "[RISOLTO (high)] 10.0.0.1 (23/tcp)") {
		t.Fatalf("email = %s", msg)
	}

	// Un evento sconosciuto si ignora: il finding resta un finding normale.
	strano := conEvento(fnd("10.0.0.1", "open-port", "tcp/23", "high", "Telnet aperto", 23), "deleted", "")
	r, err = costruisciRapporto([]any{strano}, "info", 20, false)
	if err != nil || r.Risolti != 0 || r.Voci[0].Evento != "" {
		t.Fatalf("evento sconosciuto: %+v %v", r, err)
	}
	// Con PagerDuty un risolto sotto soglia passa lo stesso, altrimenti no.
	if r, _ := costruisciRapporto(risolti[:1], "critical", 20, true); r.Totale != 1 {
		t.Fatalf("pagerduty: %+v", r)
	}
	if r, _ := costruisciRapporto(risolti[:1], "critical", 20, false); r.Totale != 0 || r.Sotto != 1 {
		t.Fatalf("altri canali: %+v", r)
	}
}

// Il corpo di risposta di un destinatario che rifiuta finisce nell'errore
// solo come estratto, senza la URL.
func TestErroreOscuraURL(t *testing.T) {
	var url string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "token sbagliato per "+url, http.StatusForbidden)
	}))
	defer srv.Close()
	url = srv.URL + "/hooks/T0KEN"
	_, err := esegui(t, `{"channel":"webhook","url":"`+url+`"}`, map[string]any{"findings": findingTipo})
	if err == nil || strings.Contains(err.Error(), "T0KEN") || !strings.Contains(err.Error(), "[oscurato]") {
		t.Fatalf("errore = %v", err)
	}
}
