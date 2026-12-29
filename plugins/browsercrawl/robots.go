package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/url"
	"time"
)

// ---------------------------------------------------------------------------
// robots.txt (RFC 9309), letto attraverso il proxy netguard.

// clientProxy costruisce un http.Client che esce SOLO dal proxy netguard
// (loopback). Non usa netguard.Transport perche' in NetnsProxy la connessione
// stessa al proxy e' su loopback (bloccata da NETGUARD_BLOCK_PRIVATE se vista
// come destinazione): e' il proxy a fare da guardia sulla destinazione reale.
func clientProxy(proxy string, ignoraTLS bool) *http.Client {
	pu, err := url.Parse(proxy)
	if err != nil {
		return nil
	}
	tr := &http.Transport{
		Proxy:               http.ProxyURL(pu),
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: ignoraTLS}, //nolint:gosec // scelta esplicita dell'utente
		MaxIdleConns:        2,
		IdleConnTimeout:     20 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   20 * time.Second,
		// Non seguiamo i redirect di robots.txt: lo leggiamo o no.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *crawler) leggiRobots(ctx context.Context) {
	if !c.o.Robots || c.clientRobots == nil {
		return
	}
	u := &url.URL{Scheme: c.o.Base.Scheme, Host: c.o.Base.Host, Path: "/robots.txt"}
	rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.clientRobots.Do(req)
	if err != nil {
		c.avvisa("robots.txt non letto: %s", pulisci(err))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		// RFC 9309: robots.txt irraggiungibile per errore del server vale come
		// divieto totale. Si visita solo la pagina di partenza.
		c.robots = &regoleRobots{tutto: true}
		c.avvisa("robots.txt ha risposto %d: per RFC 9309 vale come divieto, si visita solo la pagina di partenza", resp.StatusCode)
		return
	}
	if resp.StatusCode != http.StatusOK {
		return
	}
	corpo := make([]byte, 0, 4096)
	buf := make([]byte, 32<<10)
	for len(corpo) <= maxCorpoRobots {
		n, err := resp.Body.Read(buf)
		corpo = append(corpo, buf[:n]...)
		if err != nil {
			break
		}
	}
	c.robots = InterpretaRobots(string(corpo))
}

// accodaRobots usa i percorsi di robots.txt come fonte: sono negli endpoint
// in ogni caso, e si visitano se ammessi.
func (c *crawler) accodaRobots() {
	if c.robots == nil {
		return
	}
	for _, reg := range c.robots.Percorsi {
		p := reg.prefisso()
		if p == "" {
			continue
		}
		u, err := c.o.Base.Parse(p)
		if err != nil {
			continue
		}
		c.accoda(u, 1, fonteRobots)
	}
}

// regolaRobots e' una riga Allow o Disallow.
