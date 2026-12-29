package main

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func contieneStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestHeaderConBypass(t *testing.T) {
	out := headerConBypass(map[string]string{"User-Agent": "x", "x-bypass": "vecchio"}, "X-Bypass", "nuovo")
	var trovato, uaVisto bool
	for _, h := range out {
		if strings.EqualFold(h["name"].(string), "x-bypass") {
			if h["value"] != "nuovo" {
				t.Fatalf("il bypass va sovrascritto: %v", h)
			}
			trovato = true
		}
		if h["name"] == "User-Agent" {
			uaVisto = true
		}
	}
	if !trovato || !uaVisto {
		t.Fatalf("header mal costruiti: %v", out)
	}
}

// Con una credenziale di login (gia' legata all'host) il navigatore la offre
// al SITO su Fetch.authRequired; senza, risponde CancelAuth. In nessun caso
// tocca un CAPTCHA.
func TestNavigatoreCDPLoginSito(t *testing.T) {
	f := &browserFinto{decisioni: map[string]messaggio{}}
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	f.w = w2
	go f.servi(r1)
	defer w1.Close()
	defer w2.Close()
	conn := nuovoCDP(r2, w1)
	base, _ := NormalizzaURL("https://www.example.com/", false)
	n := &navBrowser{
		conn:  conn,
		o:     opzioni{Base: base, PerPagina: 5 * time.Second, Attesa: 0, MaxRichieste: 300, Larghezza: 800, Altezza: 600, JS: true},
		login: &login{host: "www.example.com", utente: "ospite", password: "pw-legata"},
	}
	if _, err := n.apri(context.Background(), "https://www.example.com/"); err != nil {
		t.Fatal(err)
	}
	var auth map[string]any
	json.Unmarshal(f.decisioni["r4"].Parametri, &auth)
	a := auth["authChallengeResponse"].(map[string]any)
	if a["response"] != "ProvideCredentials" || a["username"] != "ospite" || a["password"] != "pw-legata" {
		t.Fatalf("la credenziale di login host-bound va offerta al sito: %v", a)
	}
}
