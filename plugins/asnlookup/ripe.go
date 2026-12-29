package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

// Rete e' cio' che RIPEstat sa di un IP.
type Rete struct {
	ASN    []int64
	Holder map[int64]string
	Prefix string
	Paese  string
}

type clientRIPE struct {
	base      string
	hc        *http.Client
	richieste int
}

func (c *clientRIPE) chiama(ctx context.Context, call, risorsa string, dst any) error {
	if err := limite.Attendi(ctx); err != nil {
		return err
	}
	c.richieste++
	q := url.Values{}
	q.Set("resource", risorsa)
	q.Set("sourceapp", sourceApp)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/"+call+"/data.json?"+q.Encode(), nil)
	if err != nil {
		return fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "checkmate-asn-lookup/0.1")
	corpo, _, err := enrich.Leggi(c.hc, req, maxRisposta)
	if err != nil {
		return fmt.Errorf("RIPEstat %s: %v", call, err)
	}
	var busta struct {
		Status string          `json:"status"`
		Data   json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(corpo, &busta); err != nil {
		return fmt.Errorf("RIPEstat %s: risposta non interpretabile", call)
	}
	if !strings.EqualFold(busta.Status, "ok") {
		return fmt.Errorf("RIPEstat %s: status %q", call, enrich.Tronca(busta.Status, 30))
	}
	if err := json.Unmarshal(busta.Data, dst); err != nil {
		return fmt.Errorf("RIPEstat %s: dati non interpretabili", call)
	}
	return nil
}

type voceHolder struct {
	nome  string
	letto time.Time
}

var (
	muHolder sync.Mutex
	holder   = map[int64]voceHolder{}
)

func (c *clientRIPE) holder(ctx context.Context, asn int64) (string, error) {
	muHolder.Lock()
	v, ok := holder[asn]
	muHolder.Unlock()
	if ok && time.Since(v.letto) < durataHolder {
		return v.nome, nil
	}
	var d struct {
		Holder string `json:"holder"`
	}
	if err := c.chiama(ctx, "as-overview", "AS"+strconv.FormatInt(asn, 10), &d); err != nil {
		return "", err
	}
	nome := enrich.Tronca(d.Holder, 200)
	muHolder.Lock()
	if len(holder) >= maxHolderCache {
		holder = map[int64]voceHolder{}
	}
	holder[asn] = voceHolder{nome: nome, letto: time.Now()}
	muHolder.Unlock()
	return nome, nil
}

// Cerca interroga RIPEstat per un IP.
func (c *clientRIPE) Cerca(ctx context.Context, ip netip.Addr, geo bool) (Rete, error) {
	r := Rete{Holder: map[int64]string{}}
	var ni struct {
		ASNs   []any  `json:"asns"`
		Prefix string `json:"prefix"`
	}
	if err := c.chiama(ctx, "network-info", ip.String(), &ni); err != nil {
		return r, err
	}
	for _, a := range ni.ASNs {
		var n int64
		switch t := a.(type) {
		case string:
			n, _ = strconv.ParseInt(strings.TrimPrefix(strings.ToUpper(t), "AS"), 10, 64)
		case float64:
			n = int64(t)
		}
		if n > 0 && n <= 4294967295 && len(r.ASN) < 10 {
			r.ASN = append(r.ASN, n)
		}
	}
	if p, err := netip.ParsePrefix(strings.TrimSpace(ni.Prefix)); err == nil {
		r.Prefix = p.String()
	}
	for _, a := range r.ASN {
		h, err := c.holder(ctx, a)
		if err != nil {
			return r, err
		}
		r.Holder[a] = h
	}
	if geo {
		var g struct {
			Risorse []struct {
				Luoghi []struct {
					Paese string  `json:"country"`
					Copre float64 `json:"covered_percentage"`
				} `json:"locations"`
			} `json:"located_resources"`
		}
		if err := c.chiama(ctx, "maxmind-geo-lite", ip.String(), &g); err != nil {
			return r, err
		}
		meglio := -1.0
		for _, x := range g.Risorse {
			for _, l := range x.Luoghi {
				p := strings.ToUpper(strings.TrimSpace(l.Paese))
				if codicePaese.MatchString(p) && l.Copre > meglio {
					r.Paese, meglio = p, l.Copre
				}
			}
		}
	} else {
		var g struct {
			Risorse []struct {
				Luogo string `json:"location"`
			} `json:"located_resources"`
		}
		if err := c.chiama(ctx, "rir-stats-country", ip.String(), &g); err != nil {
			return r, err
		}
		for _, x := range g.Risorse {
			if p := strings.ToUpper(strings.TrimSpace(x.Luogo)); codicePaese.MatchString(p) {
				r.Paese = p
				break
			}
		}
	}
	return r, nil
}
