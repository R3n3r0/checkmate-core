package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/netguard"
)

// blocco chiede al RIR il blocco che contiene p.
func (c *clientRDAP) blocco(ctx context.Context, p netip.Prefix) (*bloccoRDAP, error) {
	famiglia := "ipv4"
	if p.Addr().Is6() {
		famiglia = "ipv6"
	}
	servizi, err := c.bootstrap(ctx, famiglia)
	if err != nil {
		return nil, err
	}
	base, meglio := "", -1
	for _, s := range servizi {
		if s.pref.Bits() <= p.Bits() && s.pref.Contains(p.Addr()) && s.pref.Bits() > meglio {
			base, meglio = s.url, s.pref.Bits()
		}
	}
	if base == "" {
		return nil, fmt.Errorf("nessun registro RDAP per %s", p)
	}
	b := &bloccoRDAP{Server: netguard.Oscura(base)}
	dest := strings.TrimSuffix(base, "/") + "/ip/" + p.Addr().String() + "/" + strconv.Itoa(p.Bits())
	if err := limiteRDAP.Attendi(ctx); err != nil {
		return nil, err
	}
	c.richieste++
	corpo, err := c.get(ctx, dest, maxRispostaRDAP)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", b.Server, err)
	}
	var d struct {
		ObjectClassName string `json:"objectClassName"`
		Handle          string `json:"handle"`
		Name            string `json:"name"`
		Country         string `json:"country"`
		Start           string `json:"startAddress"`
		End             string `json:"endAddress"`
		Entities        []struct {
			Roles []string `json:"roles"`
			Vcard []any    `json:"vcardArray"`
		} `json:"entities"`
	}
	if json.Unmarshal(corpo, &d) != nil || (d.ObjectClassName != "" && d.ObjectClassName != "ip network") {
		return nil, fmt.Errorf("%s: risposta non valida", b.Server)
	}
	b.Handle = enrich.Tronca(pulisciTesto(d.Handle), 80)
	b.Nome = enrich.Tronca(pulisciTesto(d.Name), maxTestoRDAP)
	if pc := strings.ToUpper(strings.TrimSpace(d.Country)); len(pc) == 2 {
		b.Paese = pc
	}
	if s, e1 := netip.ParseAddr(strings.TrimSpace(d.Start)); e1 == nil {
		if f, e2 := netip.ParseAddr(strings.TrimSpace(d.End)); e2 == nil {
			b.Intervallo = s.String() + " - " + f.String()
		}
	}
	for _, e := range d.Entities {
		if contiene(e.Roles, "registrant") {
			if fn := fnDiVcard(e.Vcard); fn != "" {
				b.Org = enrich.Tronca(pulisciTesto(fn), maxTestoRDAP)
				break
			}
		}
	}
	return b, nil
}

// fnDiVcard legge il campo fn di un jCard (RFC 7095): ["vcard", [[nome,
// parametri, tipo, valore], ...]].
func fnDiVcard(v []any) string {
	if len(v) < 2 {
		return ""
	}
	campi, ok := v[1].([]any)
	if !ok {
		return ""
	}
	for _, c := range campi {
		x, ok := c.([]any)
		if !ok || len(x) < 4 {
			continue
		}
		if nome, _ := x[0].(string); nome == "fn" {
			s, _ := x[3].(string)
			return s
		}
	}
	return ""
}

func (c *clientRDAP) get(ctx context.Context, dest string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dest, nil)
	if err != nil {
		return nil, errors.New("URL non valida")
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", userAgent)
	corpo, _, err := enrich.Leggi(c.hc, req, max)
	if err != nil {
		return nil, errors.New(pulisci(err))
	}
	return corpo, nil
}
