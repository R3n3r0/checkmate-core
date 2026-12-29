package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestFindingWebhookFormaESoglia(t *testing.T) {
	srv, corpi := ricevitore(t)
	out, err := esegui(t, `{"channel":"webhook","url":"`+srv.URL+`","min_severity":"high"}`,
		map[string]any{"findings": findingTipo})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Data["sent"] != true {
		t.Fatalf("uscite = %v", out.Data)
	}
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("notify non deve emettere findings: ne diventerebbe proprietario")
	}
	if len(*corpi) != 1 {
		t.Fatalf("attesa una richiesta, ne ho %d", len(*corpi))
	}
	var got struct {
		Summary        string           `json:"summary"`
		Counts         map[string]int   `json:"counts"`
		Findings       []map[string]any `json:"findings"`
		Total          int              `json:"total"`
		Assets         int              `json:"assets"`
		BelowThreshold int              `json:"below_threshold"`
		Omitted        int              `json:"omitted"`
		MinSeverity    string           `json:"min_severity"`
	}
	if err := json.Unmarshal((*corpi)[0], &got); err != nil {
		t.Fatalf("corpo non JSON: %v", err)
	}
	if got.Summary != "checkmate: 3 finding (2 critical, 1 high) su 3 asset" {
		t.Errorf("summary = %q", got.Summary)
	}
	if got.Total != 3 || got.Assets != 3 || got.BelowThreshold != 2 || got.Omitted != 0 || got.MinSeverity != "high" {
		t.Errorf("conteggi = %+v", got)
	}
	attesi := map[string]int{"critical": 2, "high": 1, "medium": 0, "low": 0, "info": 0}
	for k, v := range attesi {
		if n, ok := got.Counts[k]; !ok || n != v {
			t.Errorf("counts[%s] = %d (%v), atteso %d", k, n, ok, v)
		}
	}
	if len(got.Findings) != 3 {
		t.Fatalf("findings = %v", got.Findings)
	}
	// Ordine: gravita' decrescente, poi asset.
	if got.Findings[0]["asset"] != "10.0.0.2" || got.Findings[1]["asset"] != "10.0.0.3" || got.Findings[2]["severity"] != "high" {
		t.Errorf("ordine sbagliato: %v", got.Findings)
	}
	f := got.Findings[0]
	for _, k := range []string{"fingerprint", "asset", "kind", "key", "severity", "title", "port", "protocol"} {
		if _, ok := f[k]; !ok {
			t.Errorf("campo %q assente: %v", k, f)
		}
	}
	if fp, _ := f["fingerprint"].(string); len(fp) != 32 {
		t.Errorf("impronta = %q", fp)
	}
}

func TestFindingSoloSeCe(t *testing.T) {
	srv, corpi := ricevitore(t)
	sotto := []any{fnd("10.0.0.1", "open-port", "tcp/22", "low", "SSH", 22)}

	out, err := esegui(t, `{"channel":"slack","url":"`+srv.URL+`","min_severity":"high"}`,
		map[string]any{"findings": sotto})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Data["sent"] != false || out.Data["reason"] != "nessun finding sopra la soglia" {
		t.Errorf("uscite = %v", out.Data)
	}
	if len(*corpi) != 0 {
		t.Fatalf("non doveva partire nulla, ricevuto %s", (*corpi)[0])
	}

	// Anche la lista vuota (uno scanner che non ha trovato nulla) tace.
	if out, err := esegui(t, `{"channel":"slack","url":"`+srv.URL+`"}`, map[string]any{"findings": []any{}}); err != nil || out.Data["sent"] != false {
		t.Fatalf("lista vuota: %v %v", out.Data, err)
	}

	// Con only_if_any=false si manda comunque il riepilogo.
	out, err = esegui(t, `{"channel":"webhook","url":"`+srv.URL+`","min_severity":"high","only_if_any":false}`,
		map[string]any{"findings": sotto})
	if err != nil || out.Data["sent"] != true {
		t.Fatalf("only_if_any=false: %v %v", out.Data, err)
	}
	if len(*corpi) != 1 || !strings.Contains(string((*corpi)[0]), `"summary":"checkmate: 0 finding su 0 asset"`) {
		t.Errorf("corpo = %s", *corpi)
	}
}

func TestFindingTetto(t *testing.T) {
	srv, corpi := ricevitore(t)
	var tanti []any
	for i := 0; i < 30; i++ {
		tanti = append(tanti, fnd(fmt.Sprintf("10.0.1.%d", i), "open-port", "tcp/23", "high", "Telnet aperto", 23))
	}
	if _, err := esegui(t, `{"channel":"slack","url":"`+srv.URL+`","max_items":5}`, map[string]any{"findings": tanti}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var slack map[string]any
	_ = json.Unmarshal((*corpi)[0], &slack)
	testo, _ := slack["text"].(string)
	if n := strings.Count(testo, "Telnet aperto"); n != 5 {
		t.Errorf("righe elencate = %d, attese 5:\n%s", n, testo)
	}
	if !strings.Contains(testo, "… e altri 25") {
		t.Errorf("manca il resto:\n%s", testo)
	}

	if _, err := esegui(t, `{"channel":"webhook","url":"`+srv.URL+`"}`, map[string]any{"findings": tanti}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var web struct {
		Findings []any `json:"findings"`
		Omitted  int   `json:"omitted"`
		Total    int   `json:"total"`
	}
	_ = json.Unmarshal((*corpi)[1], &web)
	if len(web.Findings) != 20 || web.Omitted != 10 || web.Total != 30 {
		t.Errorf("default max_items: %d elencati, %d omessi, %d totali", len(web.Findings), web.Omitted, web.Total)
	}

	for _, cfg := range []string{`{"max_items":201}`, `{"max_items":-1}`, `{"min_severity":"grave"}`} {
		c := strings.Replace(cfg, "{", `{"channel":"webhook","url":"`+srv.URL+`",`, 1)
		if _, err := esegui(t, c, map[string]any{"findings": tanti}); err == nil {
			t.Errorf("%s: config fuori scala accettata", cfg)
		}
	}
}

// Le forme che arrivano davvero: un finding solo, la lista di liste di
// collect, l'esito intero di un nodo.
func TestFindingFormeIngresso(t *testing.T) {
	casi := map[string]any{
		"singolo":        fnd("10.0.0.1", "open-port", "tcp/23", "high", "Telnet aperto", 23),
		"lista di liste": []any{[]any{fnd("10.0.0.1", "open-port", "tcp/23", "high", "Telnet aperto", 23)}, []any{}},
		"esito di nodo":  map[string]any{"result": map[string]any{"host": "x"}, "findings": []any{fnd("10.0.0.1", "open-port", "tcp/23", "high", "Telnet aperto", 23)}},
		"doppione":       []any{fnd("10.0.0.1", "open-port", "tcp/23", "low", "Telnet aperto", 23), fnd("10.0.0.1", "open-port", "tcp/23", "high", "Telnet aperto", 23)},
	}
	for nome, v := range casi {
		t.Run(nome, func(t *testing.T) {
			srv, corpi := ricevitore(t)
			if _, err := esegui(t, `{"channel":"webhook","url":"`+srv.URL+`"}`, map[string]any{"findings": v}); err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if !strings.Contains(string((*corpi)[0]), `"summary":"checkmate: 1 finding (1 high) su 1 asset"`) {
				t.Errorf("corpo = %s", (*corpi)[0])
			}
		})
	}
	if _, err := esegui(t, `{"channel":"webhook","url":"http://x/"}`, map[string]any{"findings": "testo"}); err == nil {
		t.Error("un testo sulla porta findings deve essere rifiutato")
	}
}
