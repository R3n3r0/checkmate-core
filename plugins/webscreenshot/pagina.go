package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// --- una pagina ---

// pagina e' lo stato di una pagina in caricamento, aggiornato dagli eventi.
type pagina struct {
	sessione string
	mu       sync.Mutex
	// risposte dei documenti per frame: la principale si sceglie quando
	// Page.navigate dice quale e' il frame.
	documenti map[string]rispostaDoc
	caricata  chan struct{}
	unaVolta  sync.Once
	richieste int
	bloccate  int
	oltre     bool
	authSito  bool
	authProxy int
	crash     bool
}

type rispostaDoc struct {
	url    string
	status int
	mime   string
}

func (p *pagina) segnaCaricata() { p.unaVolta.Do(func() { close(p.caricata) }) }

func riassumi(p *pagina, e *esito, o opzioni) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e.richieste, e.bloccate = p.richieste, p.bloccate
	if p.oltre {
		e.avvisi = append(e.avvisi, fmt.Sprintf("oltre %d richieste (max_requests): le altre sono state bloccate", o.maxRichieste))
	}
	if p.authSito {
		e.avvisi = append(e.avvisi, "il sito chiede un'autenticazione: nessuna credenziale è stata provata")
	}
}

func chiudiScheda(c *cdp, id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = c.Chiama(ctx, "", "Target.closeTarget", map[string]any{"targetId": id})
}

// immagineValida controlla la firma del formato chiesto: la console mostra
// solo PNG e JPEG veri.
func immagineValida(b []byte, formato string) bool {
	if formato == "png" {
		return len(b) > 8 && string(b[:8]) == "\x89PNG\r\n\x1a\n"
	}
	return len(b) > 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF
}

// esito e' il risultato di una URL.
type esito struct {
	url       string
	finale    string
	status    int
	titolo    string
	immagine  []byte
	errore    string
	richieste int
	bloccate  int
	avvisi    []string
}

type paramRichiesta struct {
	IDRichiesta string `json:"requestId"`
	Richiesta   struct {
		URL string `json:"url"`
	} `json:"request"`
	Sfida *struct {
		Sorgente string `json:"source"`
		Origine  string `json:"origin"`
	} `json:"authChallenge"`
}

// gestisciEventi consuma gli eventi del browser finche' ctx non scade:
// sblocca o ferma ogni richiesta della pagina, risponde all'autenticazione
// del proxy e registra stato e caricamento.
func gestisciEventi(ctx context.Context, c *cdp, p *pagina, o opzioni, utente, token string) {
	for {
		ev, ok := c.Evento(ctx)
		if !ok {
			return
		}
		if ev.Sessione != p.sessione {
			continue
		}
		switch ev.Metodo {
		case "Fetch.requestPaused":
			var pr paramRichiesta
			if json.Unmarshal(ev.Parametri, &pr) != nil || pr.IDRichiesta == "" {
				continue
			}
			u := strings.ToLower(pr.Richiesta.URL)
			p.mu.Lock()
			blocca := ""
			switch {
			case !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://"):
				blocca = "BlockedByClient"
			case p.richieste >= o.maxRichieste:
				blocca, p.oltre = "BlockedByClient", true
			}
			if blocca != "" {
				p.bloccate++
			} else {
				p.richieste++
			}
			p.mu.Unlock()
			if blocca != "" {
				_, _ = c.Chiama(ctx, p.sessione, "Fetch.failRequest", map[string]any{"requestId": pr.IDRichiesta, "errorReason": blocca})
			} else {
				_, _ = c.Chiama(ctx, p.sessione, "Fetch.continueRequest", map[string]any{"requestId": pr.IDRichiesta})
			}
		case "Fetch.authRequired":
			var pr paramRichiesta
			if json.Unmarshal(ev.Parametri, &pr) != nil || pr.IDRichiesta == "" {
				continue
			}
			risposta := map[string]any{"response": "CancelAuth"}
			p.mu.Lock()
			if pr.Sfida != nil && pr.Sfida.Sorgente == "Proxy" {
				// La credenziale del proxy netguard, e solo quella; dopo
				// qualche rifiuto si smette, invece di insistere.
				p.authProxy++
				if p.authProxy <= maxAuthProxy {
					risposta = map[string]any{"response": "ProvideCredentials", "username": utente, "password": token}
				}
			} else {
				// Un sito che chiede una password: nessuna credenziale si
				// prova, la pagina resta quella dell'errore 401.
				p.authSito = true
			}
			p.mu.Unlock()
			_, _ = c.Chiama(ctx, p.sessione, "Fetch.continueWithAuth", map[string]any{"requestId": pr.IDRichiesta, "authChallengeResponse": risposta})
		case "Network.responseReceived":
			var r struct {
				Tipo     string `json:"type"`
				Frame    string `json:"frameId"`
				Risposta struct {
					URL    string `json:"url"`
					Status int    `json:"status"`
					Mime   string `json:"mimeType"`
				} `json:"response"`
			}
			if json.Unmarshal(ev.Parametri, &r) == nil && r.Tipo == "Document" && r.Frame != "" {
				p.mu.Lock()
				p.documenti[r.Frame] = rispostaDoc{url: r.Risposta.URL, status: r.Risposta.Status, mime: r.Risposta.Mime}
				p.mu.Unlock()
			}
		case "Page.loadEventFired":
			p.segnaCaricata()
		case "Inspector.targetCrashed":
			p.mu.Lock()
			p.crash = true
			p.mu.Unlock()
			p.segnaCaricata()
		}
	}
}

// spiegaErrore traduce gli errori di rete di Chromium che contano.
func spiegaErrore(e string) string {
	switch {
	case strings.Contains(e, "ERR_TUNNEL_CONNECTION_FAILED"), strings.Contains(e, "ERR_PROXY_CONNECTION_FAILED"):
		return e + ": il proxy netguard ha rifiutato la destinazione o non la raggiunge (il motivo è nel log dello scanner)"
	case strings.Contains(e, "ERR_PROXY_AUTH"):
		return e + ": credenziale del proxy netguard rifiutata"
	case strings.Contains(e, "ERR_CERT"):
		return e + ": certificato non valido (ignore_tls_errors per fotografarla comunque)"
	case strings.Contains(e, "ERR_BLOCKED_BY_CLIENT"):
		return e + ": richiesta bloccata dal plugin"
	}
	return e
}
