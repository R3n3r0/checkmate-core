package httpcore

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// Client e' un client HTTP riusabile: un solo *http.Client su un *http.Transport
// derivato da netguard.Transport() (Dialer controllato, proxy d'ambiente
// spento). E' sicuro per l'uso concorrente.
type Client struct {
	http *http.Client
	tr   *http.Transport
	opt  Options
}

// New costruisce il Client. Tutta la configurazione TLS passa di qui: e'
// l'unico punto con InsecureSkipVerify (e col solo nolint:gosec del pacchetto).
func New(opt Options) *Client {
	opt = opt.conDefault()
	tr := netguard.Transport()
	tr.TLSClientConfig = &tls.Config{RootCAs: opt.RootCAs, InsecureSkipVerify: opt.InsecureTLS} //nolint:gosec // scelta esplicita dell'utente
	tr.MaxResponseHeaderBytes = opt.MaxHeaderBytes
	tr.MaxIdleConns = opt.MaxIdleConns
	tr.MaxIdleConnsPerHost = opt.MaxIdleConnsPerHost
	c := &Client{tr: tr, opt: opt}
	c.http = &http.Client{
		Transport:     tr,
		CheckRedirect: c.controllaRedirect,
	}
	return c
}

// Fetch esegue la richiesta. Prima consulta la cache di run (se presente); solo
// in caso di miss attende il limiter per host e avvia il ciclo di ritentativi
// (che imposta il timeout di richiesta, gli header e legge il corpo). Cosi' un
// cache-hit non paga il rate-limit: si limitano solo le richieste di rete vere.
func (c *Client) Fetch(ctx context.Context, req Request) (*Response, error) {
	esegui := func(ctx context.Context) (*Response, error) {
		if c.opt.Limiter != nil {
			if err := c.opt.Limiter.Wait(ctx, hostDi(req.URL)); err != nil {
				return nil, err
			}
		}
		return c.conRetry(ctx, req)
	}
	if c.opt.Cache != nil {
		return c.opt.Cache.Do(ctx, ChiaveCache(req.Method, req.URL), esegui)
	}
	return esegui(ctx)
}

// FetchPagina e' la scorciatoia comune: normalizza la URL e fa una GET.
func (c *Client) FetchPagina(ctx context.Context, rawURL string, maxBody int64) (*Response, error) {
	norm, err := NormalizzaURL(rawURL, 0)
	if err != nil {
		return nil, err
	}
	return c.Fetch(ctx, Request{Method: http.MethodGet, URL: norm, MaxBody: maxBody})
}

// conRetry ripete unaVolta secondo la RetryPolicy, con backoff, solo sugli
// esiti transitori.
func (c *Client) conRetry(ctx context.Context, req Request) (*Response, error) {
	pol := c.opt.Retry
	for tent := 0; ; tent++ {
		resp, err := c.unaVolta(ctx, req)
		if tent >= pol.Max || !transitorio(resp, err, pol.SoloTransitori) {
			return resp, err
		}
		t := time.NewTimer(backoff(pol.Backoff, tent))
		select {
		case <-ctx.Done():
			t.Stop()
			return resp, err
		case <-t.C:
		}
	}
}

// unaVolta esegue una singola richiesta: timeout di richiesta (mai
// Client.Timeout), header di default, Do, lettura del corpo e raccolta degli
// hop di redirect.
func (c *Client) unaVolta(ctx context.Context, req Request) (*Response, error) {
	ctx, cancel := context.WithTimeout(ctx, c.opt.RequestTimeout)
	defer cancel()
	hops := &[]*url.URL{}
	ctx = context.WithValue(ctx, chiaveHops{}, hops)

	metodo := req.Method
	if metodo == "" {
		metodo = http.MethodGet
	}
	var corpo io.Reader
	if len(req.Body) > 0 {
		corpo = bytes.NewReader(req.Body)
	}
	hr, err := http.NewRequestWithContext(ctx, metodo, req.URL, corpo)
	if err != nil {
		return nil, fmt.Errorf("richiesta non valida: %s", Pulisci(err))
	}
	c.intestazioni(hr, req)

	resp, err := c.http.Do(hr)
	if err != nil {
		// Si preserva l'identita' del blocco di netguard (il messaggio del
		// sentinel e' gia' sicuro, senza URL): cosi' errors.Is continua a
		// riconoscerlo dopo il wrapping di http.Client, il retry non lo ritenta
		// (vedi transitorio) e i plugin possono distinguerlo. Gli altri errori
		// si ripuliscono da URL e dettagli.
		if errors.Is(err, netguard.ErrBloccato) {
			return nil, netguard.ErrBloccato
		}
		return nil, errors.New(Pulisci(err))
	}
	defer resp.Body.Close()
	r, err := leggiRisposta(resp, req)
	if r != nil {
		r.Hops = *hops
	}
	return r, err
}

// intestazioni copia gli header della Request e mette i default di User-Agent
// e Accept se non gia' impostati.
func (c *Client) intestazioni(hr *http.Request, req Request) {
	for k, vv := range req.Header {
		for _, v := range vv {
			hr.Header.Add(k, v)
		}
	}
	if hr.Header.Get("User-Agent") == "" {
		hr.Header.Set("User-Agent", c.opt.UserAgent)
	}
	accept := req.Accept
	if accept == "" {
		accept = "*/*"
	}
	if hr.Header.Get("Accept") == "" {
		hr.Header.Set("Accept", accept)
	}
}
