package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestFotografa(t *testing.T) {
	f := installaFinto(t)
	out, err := esegui(t, map[string]any{"wait_ms": 0}, map[string]any{"url": []any{
		map[string]any{"url": "https://www.example.com/login?token=abc#x"}, "https://rifiutato.example.com",
	}})
	if err != nil {
		t.Fatal(err)
	}
	// Proxy senza credenziale nella riga di comando.
	if f.argomenti.proxyHost != "127.0.0.1:43210" {
		t.Fatalf("proxy %q", f.argomenti.proxyHost)
	}
	for _, a := range argomenti(f.argomenti, "/tmp/p") {
		if strings.Contains(a, proxyToken) {
			t.Fatal("token del proxy nella riga di comando")
		}
	}
	d := f.decisioni
	if d["r1"].Metodo != "Fetch.continueRequest" || d["r2"].Metodo != "Fetch.failRequest" {
		t.Fatalf("richieste: r1 %s, r2 %s", d["r1"].Metodo, d["r2"].Metodo)
	}
	var auth map[string]any
	json.Unmarshal(d["r3"].Parametri, &auth)
	if r := auth["authChallengeResponse"].(map[string]any); r["response"] != "ProvideCredentials" || r["username"] != "checkmate" || r["password"] != proxyToken {
		t.Fatalf("autenticazione del proxy: %v", r)
	}
	json.Unmarshal(d["r4"].Parametri, &auth)
	if r := auth["authChallengeResponse"].(map[string]any); r["response"] != "CancelAuth" {
		t.Fatalf("autenticazione del sito: nessuna credenziale va provata, %v", r)
	}

	righe := out.Data["result"].([]map[string]any)
	if len(righe) != 2 {
		t.Fatalf("righe %+v", righe)
	}
	ok, ko := righe[0], righe[1]
	if ok["url"] != "https://www.example.com/login" || ok["status"] != 200 || ok["title"] != "Pannello di prova" || ok["error"] != nil {
		t.Fatalf("riga riuscita %+v", ok)
	}
	// La URL finale perde la query, che puo' portare una sessione.
	if ok["final_url"] != "https://www.example.com/loginhome" || ok["blocked"] != 1 {
		t.Fatalf("riga riuscita %+v", ok)
	}
	if !strings.Contains(ko["error"].(string), "proxy netguard") {
		t.Fatalf("riga fallita %+v", ko)
	}
	var render struct {
		Immagini []map[string]any `json:"images"`
	}
	json.Unmarshal(out.Render, &render)
	if len(render.Immagini) != 1 || render.Immagini[0]["content_type"] != "image/jpeg" || render.Immagini[0]["base64"] != base64.StdEncoding.EncodeToString(jpegFinto) {
		t.Fatalf("render %+v", render)
	}
	b, _ := json.Marshal(out.Data)
	if strings.Contains(string(b), "base64") || strings.Contains(string(b), proxyToken) || strings.Contains(string(b), "segreta") {
		t.Fatalf("immagini, token o query nei dati: %s", b)
	}
	if strings.Contains(string(out.Render), proxyToken) {
		t.Fatal("token del proxy nella vista")
	}
}

func TestSenzaProxy(t *testing.T) {
	installaFinto(t)
	raw, _ := json.Marshal(map[string]any{"urls": []string{"https://www.example.com"}})
	_, err := webscreenshot{}.Execute(context.Background(), plugincontract.Input{Config: raw})
	if err == nil || !strings.Contains(err.Error(), "proxy netguard") {
		t.Fatalf("senza proxy: %v", err)
	}
	_, err = webscreenshot{}.Execute(context.Background(), plugincontract.Input{Config: raw, Proxy: "http://u:p@10.0.0.1:3128"})
	if err == nil {
		t.Fatal("un proxy fuori dal loopback va rifiutato")
	}
}

func TestMemoriaInsufficiente(t *testing.T) {
	installaFinto(t)
	memoriaMB = func() (int, bool) { return 512, true }
	_, err := esegui(t, map[string]any{"urls": []string{"https://www.example.com"}}, nil)
	if err == nil || !strings.Contains(err.Error(), "PLUGIN_MEMORY_MB") {
		t.Fatalf("memoria: %v", err)
	}
}

func TestURLNonValide(t *testing.T) {
	installaFinto(t)
	for _, u := range []string{"file:///etc/passwd", "javascript:alert(1)", "ftp://x.example.com", "https://", strings.Repeat("a", maxLungURL+1)} {
		if _, err := esegui(t, map[string]any{"urls": []string{u}}, nil); err == nil {
			t.Errorf("%q: atteso errore", u)
		}
	}
	molte := make([]any, 11)
	for i := range molte {
		molte[i] = "https://h" + string(rune('a'+i)) + ".example.com"
	}
	if _, err := esegui(t, map[string]any{}, map[string]any{"url": molte}); err == nil || !strings.Contains(err.Error(), "max_urls") {
		t.Fatalf("oltre max_urls: %v", err)
	}
	if _, err := esegui(t, map[string]any{}, nil); err == nil {
		t.Fatal("senza URL: atteso errore")
	}
}

func TestConfigNonValide(t *testing.T) {
	casi := []map[string]any{
		{"width": 100}, {"height": 5000}, {"format": "gif"}, {"quality": 100},
		{"wait_ms": -1}, {"wait_ms": 10001}, {"page_timeout_ms": 500}, {"max_urls": 51},
		{"max_requests": 2001}, {"timeout_ms": 540001}, {"sconosciuto": 1},
		{"urls": make([]string, urlMassime+1)},
	}
	for _, c := range casi {
		b, _ := json.Marshal(c)
		if _, err := leggiConfig(b); err == nil {
			t.Errorf("%v: atteso errore", c)
		}
	}
	o, err := leggiConfig(json.RawMessage(`{"wait_ms":0}`))
	if err != nil || o.attesa != 0 {
		t.Fatalf("wait_ms 0: %v %v", o.attesa, err)
	}
	o, _ = leggiConfig(nil)
	if o.attesa.Milliseconds() != attesaDefault || !o.js || o.formato != "jpeg" {
		t.Fatalf("default %+v", o)
	}
}
