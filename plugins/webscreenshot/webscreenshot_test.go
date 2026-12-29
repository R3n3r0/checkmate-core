package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

const (
	proxyToken = "token-del-proxy-0123456789abcdef"
	proxyURL   = "http://checkmate:" + proxyToken + "@127.0.0.1:43210"
)

// jpegFinto ha la firma di un JPEG: e' tutto cio' che il plugin controlla.
var jpegFinto = append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, []byte("immagine finta")...)

// browserFinto parla DevTools sulle pipe come chrome-headless-shell: per ogni
// navigazione chiede al plugin di decidere quattro richieste (il documento,
// una file://, l'autenticazione del proxy e quella del sito) e risponde
// solo quando le ha decise tutte.
type browserFinto struct {
	mu        sync.Mutex
	w         io.Writer
	decisioni map[string]messaggio
	comandi   []string
	argomenti opzioniBrowser
	// navigazione in attesa delle decisioni
	nav    int
	navURL string
	attese int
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
		f.mu.Lock()
		f.comandi = append(f.comandi, m.Metodo)
		f.mu.Unlock()
		risultato := map[string]any{}
		switch m.Metodo {
		case "Target.createBrowserContext":
			risultato["browserContextId"] = "ctx1"
		case "Target.createTarget":
			risultato["targetId"] = "t1"
		case "Target.attachToTarget":
			risultato["sessionId"] = "s1"
		case "Target.getTargetInfo":
			risultato["targetInfo"] = map[string]any{"title": "Pannello di prova", "url": f.navURL}
		case "Page.captureScreenshot":
			risultato["data"] = base64.StdEncoding.EncodeToString(jpegFinto)
		case "Page.navigate":
			u, _ := p["url"].(string)
			f.navURL = u
			if strings.Contains(u, "rifiutato") {
				risultato["frameId"], risultato["errorText"] = "f1", "net::ERR_TUNNEL_CONNECTION_FAILED"
				break
			}
			f.nav, f.attese = m.ID, 4
			f.evento("Fetch.requestPaused", map[string]any{"requestId": "r1", "request": map[string]any{"url": u}, "resourceType": "Document"})
			f.evento("Fetch.requestPaused", map[string]any{"requestId": "r2", "request": map[string]any{"url": "file:///etc/passwd"}})
			f.evento("Fetch.authRequired", map[string]any{"requestId": "r3", "request": map[string]any{"url": u}, "authChallenge": map[string]any{"source": "Proxy", "origin": "http://127.0.0.1:43210"}})
			f.evento("Fetch.authRequired", map[string]any{"requestId": "r4", "request": map[string]any{"url": u}, "authChallenge": map[string]any{"source": "Server", "origin": u}})
			// Chromium risponde a navigazione avviata, con il frame.
			f.manda(map[string]any{"id": m.ID, "result": map[string]any{"frameId": "f1"}})
			continue
		case "Fetch.continueRequest", "Fetch.failRequest", "Fetch.continueWithAuth":
			f.mu.Lock()
			f.decisioni[p["requestId"].(string)] = m
			f.mu.Unlock()
			f.manda(map[string]any{"id": m.ID, "result": map[string]any{}})
			f.attese--
			if f.attese == 0 && f.nav != 0 {
				// Tutto deciso: la pagina risponde e finisce di caricare.
				f.evento("Network.responseReceived", map[string]any{"type": "Document", "frameId": "f1", "response": map[string]any{"url": f.navURL + "home?sessione=segreta", "status": 200, "mimeType": "text/html"}})
				f.nav = 0
				f.evento("Page.loadEventFired", map[string]any{})
			}
			continue
		}
		f.manda(map[string]any{"id": m.ID, "result": risultato})
	}
}

func installaFinto(t *testing.T) *browserFinto {
	t.Helper()
	f := &browserFinto{decisioni: map[string]messaggio{}}
	vecchio := avviaBrowser
	avviaBrowser = func(ctx context.Context, o opzioniBrowser) (*browser, error) {
		r1, w1 := io.Pipe()
		r2, w2 := io.Pipe()
		f.w = w2
		f.argomenti = o
		go f.servi(r1)
		conn := nuovoCDP(r2, w1)
		return &browser{conn: conn, chiudi: func() { w1.Close(); w2.Close() }, stderr: func() string { return "" }}, nil
	}
	vecchiaMem := memoriaMB
	memoriaMB = func() (int, bool) { return 2048, true }
	t.Cleanup(func() { avviaBrowser, memoriaMB = vecchio, vecchiaMem })
	return f
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	t.Helper()
	raw, _ := json.Marshal(cfg)
	return webscreenshot{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: dati, Proxy: proxyURL})
}
