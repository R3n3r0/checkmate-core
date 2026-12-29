package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"go-va-continous-scanner/plugins/httpcore"
)

// nuovoClient costruisce il client httpcore condiviso: niente redirect (un 302
// verso il login non e' la risorsa), timeout per singola richiesta e tetto agli
// header come prima, TLS dalle radici del plugin. Niente limiter ne' cache: il
// ritmo lo detta la pausa per worker, e ogni percorso si chiede una volta sola.
func nuovoClient(insicuro bool) *httpcore.Client {
	return httpcore.New(httpcore.Options{
		RootCAs:        radiciTLS,
		InsecureTLS:    insicuro,
		MaxHeaderBytes: maxHeader,
		UserAgent:      "checkmate-http-exposure/0.1",
		RequestTimeout: timeoutRichiesta,
		Redirect:       httpcore.RedirectNessuno,
	})
}

// Risposta e' cio' che di una risposta serve ai controlli.
type Risposta struct {
	Status int
	Header http.Header
	// Corpo sono al massimo maxCorpo byte; vuoto per HEAD.
	Corpo []byte
	// Lunghezza e' il Content-Length dichiarato, -1 se assente.
	Lunghezza int64
}

func (r *Risposta) testo() string { return string(r.Corpo) }

// Baseline e' la risposta a un percorso che certamente non esiste.
type Baseline struct {
	Percorso string
	Get      *Risposta
	Head     *Risposta
}

type scanner struct {
	base      *url.URL
	client    *httpcore.Client
	paralleli int
	pausa     time.Duration
	// emettiRisposte accende la cattura delle risposte per la porta responses.
	emettiRisposte bool
	risposte       []rispostaCatturata
	byteRisposte   int
}

// destinazione costruisce la URL di un controllo: sotto la base, o sotto
// l'origine per i file che hanno senso solo li' (robots.txt, .well-known).
func (s *scanner) destinazione(c Controllo) string {
	p := s.base.Path + c.Percorso
	if c.Radice {
		p = c.Percorso
	}
	u := url.URL{Scheme: s.base.Scheme, Host: s.base.Host, Path: p}
	return u.String()
}

// richiedi esegue una richiesta via httpcore ed estrae cio' che ai controlli
// serve. Un 429/503 (ErrRallenta) non e' un errore di trasporto: la Risposta
// c'e' con il suo status e sara' controlla a trattarlo. Gli errori veri (niente
// risposta) si ripuliscono da URL e dettagli con pulisci.
func (s *scanner) richiedi(ctx context.Context, metodo, destinazione string) (*Risposta, error) {
	resp, err := s.client.Fetch(ctx, httpcore.Request{Method: metodo, URL: destinazione, MaxBody: maxCorpo})
	if resp == nil {
		if err != nil {
			return nil, errors.New(pulisci(err))
		}
		return nil, errors.New("nessuna risposta")
	}
	return &Risposta{
		Status:    resp.Status,
		Header:    resp.Header,
		Corpo:     resp.Body,
		Lunghezza: resp.Lunghezza,
	}, nil
}
