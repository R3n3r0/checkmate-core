package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Navigatore CDP con un browser finto sulle pipe (niente Chromium reale):
// prova le decisioni sulle richieste e sull'autenticazione.

type browserFinto struct {
	mu        sync.Mutex
	w         io.Writer
	decisioni map[string]messaggio
	nav       int
	navURL    string
	attese    int
}

func (f *browserFinto) manda(m map[string]any) {
	b, _ := json.Marshal(m)
	f.w.Write(append(b, 0))
}

func (f *browserFinto) evento(metodo string, param map[string]any) {
	f.manda(map[string]any{"method": metodo, "params": param, "sessionId": "s1"})
}

func (f *browserFinto) servi(r io.Reader) {
	br := bufio.NewReader(r)
	for {
		b, err := br.ReadBytes(0)
		if err != nil {
			return
		}
		var m messaggio
		if json.Unmarshal(b[:len(b)-1], &m) != nil {
			continue
		}
		var p map[string]any
		json.Unmarshal(m.Parametri, &p)
		risultato := map[string]any{}
		switch m.Metodo {
		case "Target.createBrowserContext":
			risultato["browserContextId"] = "ctx1"
		case "Target.createTarget":
			risultato["targetId"] = "t1"
		case "Target.attachToTarget":
			risultato["sessionId"] = "s1"
		case "Target.getTargetInfo":
			risultato["targetInfo"] = map[string]any{"title": "Casa", "url": f.navURL}
		case "Runtime.evaluate":
			risultato["result"] = map[string]any{"type": "string", "value": "<html><body><a href=\"/a\">a</a></body></html>"}
		case "Page.navigate":
			u, _ := p["url"].(string)
			f.navURL = u
			f.nav, f.attese = m.ID, 4
			f.evento("Fetch.requestPaused", map[string]any{"requestId": "r1", "request": map[string]any{"url": u}})
			f.evento("Fetch.requestPaused", map[string]any{"requestId": "r2", "request": map[string]any{"url": "file:///etc/passwd"}})
			f.evento("Fetch.authRequired", map[string]any{"requestId": "r3", "request": map[string]any{"url": u}, "authChallenge": map[string]any{"source": "Proxy"}})
			f.evento("Fetch.authRequired", map[string]any{"requestId": "r4", "request": map[string]any{"url": u}, "authChallenge": map[string]any{"source": "Server"}})
			f.manda(map[string]any{"id": m.ID, "result": map[string]any{"frameId": "f1"}})
			continue
		case "Fetch.continueRequest", "Fetch.failRequest", "Fetch.continueWithAuth":
			f.mu.Lock()
			f.decisioni[p["requestId"].(string)] = m
			f.mu.Unlock()
			f.manda(map[string]any{"id": m.ID, "result": map[string]any{}})
			f.attese--
			if f.attese == 0 && f.nav != 0 {
				f.evento("Network.responseReceived", map[string]any{"type": "Document", "frameId": "f1", "response": map[string]any{"url": f.navURL + "casa", "status": 200}})
				f.nav = 0
				f.evento("Page.loadEventFired", map[string]any{})
			}
			continue
		}
		f.manda(map[string]any{"id": m.ID, "result": risultato})
	}
}

func TestNavigatoreCDP(t *testing.T) {
	f := &browserFinto{decisioni: map[string]messaggio{}}
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	f.w = w2
	go f.servi(r1)
	defer w1.Close()
	defer w2.Close()
	conn := nuovoCDP(r2, w1)
	n := &navBrowser{
		conn:   conn,
		o:      opzioni{PerPagina: 5 * time.Second, Attesa: 0, MaxRichieste: 300, Larghezza: 800, Altezza: 600, JS: true},
		utente: "checkmate", token: proxyToken, proxy: proxyURL,
	}
	r, err := n.apri(context.Background(), "https://www.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if r.status != 200 || len(r.html) == 0 {
		t.Fatalf("reso %+v", r)
	}
	d := f.decisioni
	// Il documento continua, lo schema file:// viene bloccato.
	if d["r1"].Metodo != "Fetch.continueRequest" || d["r2"].Metodo != "Fetch.failRequest" {
		t.Fatalf("richieste: r1 %s, r2 %s", d["r1"].Metodo, d["r2"].Metodo)
	}
	var auth map[string]any
	json.Unmarshal(d["r3"].Parametri, &auth)
	if a := auth["authChallengeResponse"].(map[string]any); a["response"] != "ProvideCredentials" || a["username"] != "checkmate" || a["password"] != proxyToken {
		t.Fatalf("autenticazione del proxy: %v", a)
	}
	json.Unmarshal(d["r4"].Parametri, &auth)
	if a := auth["authChallengeResponse"].(map[string]any); a["response"] != "CancelAuth" {
		t.Fatalf("autenticazione del sito: nessuna credenziale va provata, %v", a)
	}
	if !r.authSito {
		t.Error("authSito doveva essere segnalato")
	}
	if r.bloccate != 1 {
		t.Errorf("bloccate %d", r.bloccate)
	}
}
