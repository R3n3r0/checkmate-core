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

// RIPEstat chiede al massimo 8 richieste contemporanee: qui sono
// sequenziali e al massimo 4 al secondo, condivise fra le esecuzioni.
var limiteRIPE = &enrich.Limitatore{Max: 4, Finestra: time.Second}

type clientRIPE struct {
	base      string
	hc        *http.Client
	richieste int
}

func (c *clientRIPE) chiama(ctx context.Context, call, risorsa string, dst any) error {
	if err := limiteRIPE.Attendi(ctx); err != nil {
		return fmt.Errorf("RIPEstat %s: %v", call, err)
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
	req.Header.Set("User-Agent", userAgent)
	corpo, _, err := enrich.Leggi(c.hc, req, maxRispostaRIPE)
	if err != nil {
		return fmt.Errorf("RIPEstat %s: %s", call, pulisci(err))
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

// annunciati ritorna i prefissi annunciati dall'ASN, validi e senza
// doppioni. Un elenco oltre maxPrefissiASN e' un errore, non un taglio.
func (c *clientRIPE) annunciati(ctx context.Context, asn int64) ([]netip.Prefix, error) {
	var d struct {
		Prefixes []struct {
			Prefix string `json:"prefix"`
		} `json:"prefixes"`
	}
	if err := c.chiama(ctx, "announced-prefixes", "AS"+strconv.FormatInt(asn, 10), &d); err != nil {
		return nil, err
	}
	if len(d.Prefixes) > maxPrefissiASN {
		return nil, fmt.Errorf("RIPEstat announced-prefixes: %d prefissi, oltre %d", len(d.Prefixes), maxPrefissiASN)
	}
	var out []netip.Prefix
	visti := map[netip.Prefix]bool{}
	for _, x := range d.Prefixes {
		p, err := netip.ParsePrefix(strings.TrimSpace(x.Prefix))
		if err != nil || p.Addr().Zone() != "" {
			continue
		}
		p = p.Masked()
		if (p.Addr().Is4() && p.Bits() < minBitsIPv4) || (p.Addr().Is6() && p.Bits() < minBitsIPv6) || visti[p] {
			continue
		}
		visti[p] = true
		out = append(out, p)
	}
	return out, nil
}

type voceHolder struct {
	nome  string
	letto time.Time
}

var (
	muHolder sync.Mutex
	holders  = map[int64]voceHolder{}
)

// holder ritorna l'intestatario dell'AS, in cache per 24 ore.
func (c *clientRIPE) holder(ctx context.Context, asn int64) (string, error) {
	muHolder.Lock()
	v, ok := holders[asn]
	muHolder.Unlock()
	if ok && adesso().Sub(v.letto) < durataHolder {
		return v.nome, nil
	}
	var d struct {
		Holder string `json:"holder"`
	}
	if err := c.chiama(ctx, "as-overview", "AS"+strconv.FormatInt(asn, 10), &d); err != nil {
		return "", err
	}
	nome := enrich.Tronca(pulisciTesto(d.Holder), maxTestoRDAP)
	muHolder.Lock()
	if len(holders) >= maxHolderCache {
		holders = map[int64]voceHolder{}
	}
	holders[asn] = voceHolder{nome: nome, letto: adesso()}
	muHolder.Unlock()
	return nome, nil
}

// rete ritorna gli ASN che annunciano ip e il primo intestatario.
func (c *clientRIPE) rete(ctx context.Context, ip netip.Addr) ([]int64, string, error) {
	var ni struct {
		ASNs []any `json:"asns"`
	}
	if err := c.chiama(ctx, "network-info", ip.String(), &ni); err != nil {
		return nil, "", err
	}
	var asn []int64
	for _, a := range ni.ASNs {
		var n int64
		switch t := a.(type) {
		case string:
			n, _ = strconv.ParseInt(strings.TrimPrefix(strings.ToUpper(t), "AS"), 10, 64)
		case float64:
			n = int64(t)
		}
		if n > 0 && n <= 4294967295 && len(asn) < 10 {
			asn = append(asn, n)
		}
	}
	if len(asn) == 0 {
		return nil, "", nil
	}
	h, err := c.holder(ctx, asn[0])
	return asn, h, err
}

// suggerisci cerca gli ASN il cui nome somiglia al testo (searchcomplete).
// Sono solo suggerimenti per una persona: non si espandono mai.
func (c *clientRIPE) suggerisci(ctx context.Context, testo string) ([]map[string]any, error) {
	var d struct {
		Categories []struct {
			Category    string `json:"category"`
			Suggestions []struct {
				Value       string `json:"value"`
				Description string `json:"description"`
			} `json:"suggestions"`
		} `json:"categories"`
	}
	if err := c.chiama(ctx, "searchcomplete", testo, &d); err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, cat := range d.Categories {
		if !strings.EqualFold(strings.TrimSpace(cat.Category), "ASNs") {
			continue
		}
		for _, s := range cat.Suggestions {
			x, err := validaSeme(s.Value)
			if err != nil || x.Tipo != semeASN || len(out) >= maxSuggerimenti {
				continue
			}
			out = append(out, map[string]any{
				"query": testo, "asn": x.Testo, "description": enrich.Tronca(pulisciTesto(s.Description), maxTestoRDAP),
			})
		}
	}
	return out, nil
}
