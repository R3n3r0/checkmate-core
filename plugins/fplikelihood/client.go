package main

import (
	"context"
	"fmt"
	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/netguard"
	"io"
	"net/http"
	"sync"
)

// --- client ---------------------------------------------------------------

// Client scarica dalle fonti, tutto attraverso netguard. Le fonti sono
// pubbliche e senza chiavi: alle fonti arriva solo l'identificativo della
// CVE (nel percorso), mai asset, pacchetti o versioni dell'inventario.
type Client struct {
	hc *http.Client
	mu sync.Mutex
	// Richieste fatte, per il sommario.
	Richieste int
}

func nuovoClient() *Client {
	return &Client{hc: enrich.Client()}
}

func (c *Client) apri(ctx context.Context, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	c.mu.Lock()
	c.Richieste++
	c.mu.Unlock()
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, netguard.SenzaURL(err)
	}
	return resp, nil
}

// get legge un record per CVE: (nil, nil) per un 404, il corpo altrimenti.
func (c *Client) get(ctx context.Context, u string, max int64) ([]byte, error) {
	resp, err := c.apri(ctx, u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, netguard.SenzaURL(err)
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("record oltre %d MiB", max>>20)
	}
	return b, nil
}
