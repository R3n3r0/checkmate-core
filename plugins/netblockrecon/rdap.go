package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

// I registri RDAP dei RIR limitano le richieste: una ogni 250 ms.
var limiteRDAP = &enrich.Limitatore{Max: 4, Finestra: time.Second}

type voceBootstrap struct {
	servizi  []servizioRDAP
	scadenza time.Time
}

type servizioRDAP struct {
	pref netip.Prefix
	url  string
}

var (
	muBootstrap    sync.Mutex
	cacheBootstrap = map[string]voceBootstrap{}
)

type clientRDAP struct {
	boot      string
	hc        *http.Client
	richieste int
}

// bloccoRDAP e' cio' che il RIR dice del blocco che contiene un prefisso.
type bloccoRDAP struct {
	Handle     string `json:"handle,omitempty"`
	Nome       string `json:"name,omitempty"`
	Paese      string `json:"country,omitempty"`
	Org        string `json:"org,omitempty"`
	Intervallo string `json:"range,omitempty"`
	Server     string `json:"server"`
}

// bootstrap ritorna i servizi RDAP della famiglia (ipv4 o ipv6), in memoria
// per 24 ore; se l'aggiornamento fallisce si usa la copia scaduta.
func (c *clientRDAP) bootstrap(ctx context.Context, famiglia string) ([]servizioRDAP, error) {
	sorgente := strings.TrimSuffix(c.boot, "/") + "/" + famiglia + ".json"
	muBootstrap.Lock()
	voce, ok := cacheBootstrap[sorgente]
	muBootstrap.Unlock()
	if ok && adesso().Before(voce.scadenza) {
		return voce.servizi, nil
	}
	corpo, err := c.get(ctx, sorgente, maxBootstrap)
	var servizi []servizioRDAP
	if err == nil {
		var b struct {
			Services [][][]string `json:"services"`
		}
		if json.Unmarshal(corpo, &b) != nil {
			err = errors.New("bootstrap non valido")
		}
		for _, s := range b.Services {
			if len(s) < 2 {
				continue
			}
			base := sceltaURL(s[1])
			if base == "" {
				continue
			}
			for _, t := range s[0] {
				if p, e := netip.ParsePrefix(strings.TrimSpace(t)); e == nil {
					servizi = append(servizi, servizioRDAP{pref: p.Masked(), url: base})
				}
			}
		}
		if err == nil && len(servizi) == 0 {
			err = errors.New("bootstrap vuoto")
		}
	}
	if err != nil {
		if ok {
			return voce.servizi, nil
		}
		return nil, fmt.Errorf("bootstrap %s: %v", famiglia, err)
	}
	muBootstrap.Lock()
	cacheBootstrap[sorgente] = voceBootstrap{servizi: servizi, scadenza: adesso().Add(durataBootstrap)}
	muBootstrap.Unlock()
	return servizi, nil
}

// sceltaURL preferisce https e scarta le URL con credenziali.
func sceltaURL(l []string) string {
	var chiaro string
	for _, u := range l {
		p, err := url.Parse(strings.TrimSpace(u))
		if err != nil || p.Host == "" || p.User != nil {
			continue
		}
		if p.Scheme == "https" {
			return strings.TrimSpace(u)
		}
		if p.Scheme == "http" && chiaro == "" {
			chiaro = strings.TrimSpace(u)
		}
	}
	return chiaro
}
