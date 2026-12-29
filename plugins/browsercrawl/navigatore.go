package main

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"sync"
)

// ---------------------------------------------------------------------------
// Navigatore col browser reale (CDP). La logica di confinamento qui sopra non
// dipende da questo: nei test si usa un navigatore finto.

// reso e' il risultato di aver aperto una pagina col browser.
type reso struct {
	finale    string
	status    int
	titolo    string
	html      []byte
	richieste int
	bloccate  int
	authSito  bool
	errore    string
}

type navigatore interface {
	apri(ctx context.Context, u string) (*reso, error)
}

// navBrowser apre le pagine col Chromium avviato in browser.go, un browser
// context nuovo per ogni URL.
type navBrowser struct {
	conn    *cdp
	o       opzioni
	utente  string
	token   string
	proxy   string
	login   *login
	segreti []string
}

// stessoHostURL dice se la URL grezza di una richiesta e' dello stesso host
// (schema+host) della pagina di partenza: il token di bypass si presenta solo
// qui, mai a un CDN o a un host diverso.
func (n *navBrowser) stessoHostURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return u.Scheme == n.o.Base.Scheme && strings.EqualFold(u.Host, n.o.Base.Host)
}

// paginaCDP e' lo stato di una pagina in caricamento, aggiornato dagli eventi.
type paginaCDP struct {
	sessione  string
	mu        sync.Mutex
	documenti map[string]rispostaDoc
	caricata  chan struct{}
	unaVolta  sync.Once
	richieste int
	bloccate  int
	oltre     bool
	authSito  bool
	authProxy int
	authSitoN int
	crash     bool
}

type rispostaDoc struct {
	url    string
	status int
}

func (p *paginaCDP) segnaCaricata() { p.unaVolta.Do(func() { close(p.caricata) }) }

type paramRichiesta struct {
	IDRichiesta string `json:"requestId"`
	Richiesta   struct {
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
	} `json:"request"`
	Sfida *struct {
		Sorgente string `json:"source"`
	} `json:"authChallenge"`
}

const maxAuthProxy = 3

// gestisciEventi consuma gli eventi del browser finche' ctx non scade:
// sblocca o ferma ogni richiesta della pagina (schemi != http/https e oltre
// max_requests), risponde SOLO all'autenticazione del proxy netguard (mai a
// quella del sito), registra stato e caricamento.
func (n *navBrowser) gestisciEventi(ctx context.Context, p *paginaCDP) {
	c := n.conn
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
			case p.richieste >= n.o.MaxRichieste:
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
				par := map[string]any{"requestId": pr.IDRichiesta}
				// Token di bypass che l'app del cliente riconosce: lo si presenta
				// SOLO verso l'host di partenza (mai a un CDN o a un host diverso),
				// aggiunto agli header esistenti senza toglierne. E' l'app a
				// decidere se saltare il CAPTCHA: il plugin non lo risolve.
				if n.login.haBypass() && n.stessoHostURL(pr.Richiesta.URL) {
					par["headers"] = headerConBypass(pr.Richiesta.Headers, n.login.header, n.login.valore)
				}
				_, _ = c.Chiama(ctx, p.sessione, "Fetch.continueRequest", par)
			}
		case "Fetch.authRequired":
			var pr paramRichiesta
			if json.Unmarshal(ev.Parametri, &pr) != nil || pr.IDRichiesta == "" {
				continue
			}
			risposta := map[string]any{"response": "CancelAuth"}
			p.mu.Lock()
			if pr.Sfida != nil && pr.Sfida.Sorgente == "Proxy" {
				// La credenziale del proxy netguard, e solo quella.
				p.authProxy++
				if p.authProxy <= maxAuthProxy {
					risposta = map[string]any{"response": "ProvideCredentials", "username": n.utente, "password": n.token}
				}
			} else if n.login.haCredenziali() && n.stessoHostURL(pr.Richiesta.URL) {
				// Credenziale del proprietario (HTTP Basic/Digest), legata all'host
				// di partenza in preparaLogin: si offre SOLO verso quell'host. Il
				// rendering emette authRequired anche per sotto-risorse cross-origin
				// (CDN, API di terzi, iframe): a quelle non si manda MAI la
				// credenziale del sito, altrimenti username/password finirebbero a
				// un host mai legato. Si offre solo qualche volta: dopo i rifiuti si
				// smette, invece di insistere.
				p.authSitoN++
				if p.authSitoN <= maxAuthSito {
					risposta = map[string]any{"response": "ProvideCredentials", "username": n.login.utente, "password": n.login.password}
				} else {
					p.authSito = true
				}
			} else {
				// Un sito (o una sotto-risorsa cross-origin) che chiede una password
				// e nessuna credenziale legata a QUELL'host: non si prova nulla (un
				// login verso host non legato fallisce a monte, in preparaLogin).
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
				} `json:"response"`
			}
			if json.Unmarshal(ev.Parametri, &r) == nil && r.Tipo == "Document" && r.Frame != "" {
				p.mu.Lock()
				p.documenti[r.Frame] = rispostaDoc{url: r.Risposta.URL, status: r.Risposta.Status}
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
