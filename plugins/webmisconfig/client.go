package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"go-va-continous-scanner/plugins/httpcore"
)

// nuovoClient costruisce il client httpcore. Con follow_redirects si seguono i
// redirect solo sulla stessa origine (schema, host e porta): un 302 verso il
// login o verso un altro sito non e' la pagina che la config nomina; fino a
// maxRedirect. Senza, ci si ferma alla prima risposta. Niente limiter ne'
// cache: il ritmo lo detta la pausa per richiesta.
func nuovoClient(insicuro, segui bool) *httpcore.Client {
	redirect := httpcore.RedirectNessuno
	if segui {
		redirect = httpcore.RedirectStessaOrigine
	}
	return httpcore.New(httpcore.Options{
		RootCAs:        radiciTLS,
		InsecureTLS:    insicuro,
		MaxHeaderBytes: maxHeader,
		UserAgent:      userAgent,
		RequestTimeout: timeoutRichiesta,
		Redirect:       redirect,
		MaxRedirect:    maxRedirect,
	})
}

// Risposta e' cio' che di una risposta serve ai controlli.
type Risposta struct {
	Status int
	Header http.Header
	// Corpo sono al massimo maxCorpo byte.
	Corpo []byte
}

func (r *Risposta) testo() string { return string(r.Corpo) }

type scanner struct {
	base   *url.URL
	client *httpcore.Client
	pausa  time.Duration
	// richieste conta le richieste inviate, per il riepilogo.
	richieste int
	// emettiRisposte accende la cattura delle risposte GET per la porta
	// responses; visteRisposte dedup per URL.
	emettiRisposte bool
	risposte       []rispostaCatturata
	visteRisposte  map[string]bool
	byteRisposte   int
}

// destinazione costruisce la URL di un percorso sotto la base, o sotto
// l'origine se radice.
func (s *scanner) destinazione(percorso string, radice bool) string {
	p := s.base.Path + percorso
	if radice {
		p = percorso
	}
	if p == "" {
		p = "/"
	}
	return (&url.URL{Scheme: s.base.Scheme, Host: s.base.Host, Path: p}).String()
}

// richiedi invia una richiesta senza corpo. header sono gli header aggiunti
// (Origin per CORS, il marcatore per TRACE). Un 429/503 non e' una pagina da
// valutare: e' il segnale di rallentare, e torna come errore con il consiglio
// su delay_ms, come prima.
func (s *scanner) richiedi(ctx context.Context, metodo, destinazione string, header map[string]string) (*Risposta, error) {
	if metodo != http.MethodGet && metodo != http.MethodOptions && metodo != http.MethodTrace {
		// Difesa in profondita': nessun ramo del codice deve poter scrivere.
		return nil, fmt.Errorf("metodo %s non ammesso", metodo)
	}
	if s.richieste > 0 && s.pausa > 0 {
		t := time.NewTimer(s.pausa)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, errors.New(pulisci(ctx.Err()))
		case <-t.C:
		}
	}
	s.richieste++

	var h http.Header
	if len(header) > 0 {
		h = make(http.Header, len(header))
		for k, v := range header {
			h.Set(k, v)
		}
	}
	resp, err := s.client.Fetch(ctx, httpcore.Request{Method: metodo, URL: destinazione, Header: h, MaxBody: maxCorpo})
	if resp != nil && resp.Rallenta {
		return nil, fmt.Errorf("risposta %d: il server limita le richieste, aumentare delay_ms", resp.Status)
	}
	if err != nil {
		return nil, errors.New(pulisci(err))
	}
	if resp == nil {
		return nil, errors.New("nessuna risposta")
	}
	r := &Risposta{Status: resp.Status, Header: resp.Header, Corpo: resp.Body}
	// Solo le GET portano un corpo utile a detect; OPTIONS/TRACE no.
	if metodo == http.MethodGet {
		s.catturaRisposta(destinazione, r)
	}
	return r, nil
}
