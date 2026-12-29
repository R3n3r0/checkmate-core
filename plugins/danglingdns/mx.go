package main

import (
	"context"
	"fmt"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
)

func (c *controllore) controllaMX(ctx context.Context, host string, e *esitoNome) {
	m, err := c.chiedi(ctx, host, dns.TypeMX)
	if err != nil {
		e.errore("mx", "", err)
		return
	}
	switch m.Rcode {
	case dns.RcodeSuccess:
	case dns.RcodeNameError:
		e.riga("mx", "", statoSaltato, "il nome non esiste")
		return
	case dns.RcodeServerFailure:
		// La zona non risolve: i record MX non sono serviti a nessuno. La
		// delega rotta, se c'e', la riporta il controllo ns.
		e.riga("mx", "", statoSaltato, "il resolver risponde SERVFAIL: la zona non risolve")
		return
	default:
		e.errore("mx", "", fmt.Errorf("il resolver ha risposto %s", dns.RcodeToString[m.Rcode]))
		return
	}
	n := 0
	for _, rr := range m.Answer {
		mx, ok := rr.(*dns.MX)
		if !ok || nomeDi(mx.Hdr.Name) != host {
			continue
		}
		t := nomeDi(mx.Mx)
		if t == "" {
			continue // null MX (RFC 7505): il dominio non riceve posta
		}
		if n++; n > maxMX {
			break
		}
		if _, ok := NormalizzaHost(t); !ok {
			e.riga("mx", tronca(t, 100), statoSaltato, "nome non valido")
			continue
		}
		dom := Registrabile(t)
		reg := c.registrazione(ctx, dom)
		if reg.err != nil {
			e.errore("mx", t, reg.err)
			return
		}
		ev := map[string]any{"mx": t, "preference": mx.Preference, "registrable_domain": dom}
		switch reg.Stato {
		case regNonRegistrato, regScaduto:
			reg.evidenza(ev)
			ev["state"] = reg.Stato
			cosa := "non e' registrato"
			if reg.Stato == regScaduto {
				cosa = "e' scaduto o in cancellazione"
			}
			e.finding("mx", t, reg.Stato, plugincontract.Finding{
				Asset: host, Kind: kindDangling, Key: "mx/" + t, Severity: plugincontract.SeverityMedium,
				Title: fmt.Sprintf("MX verso %s, in un dominio che %s", t, cosa),
				Detail: fmt.Sprintf("La posta per %s va a %s, il cui dominio %s %s: chi lo registra riceve la posta del dominio, compresi reset di password e fatture. "+
					"Togliere il record MX o sostituirlo con il server di posta in uso.", host, t, dom, cosa),
				Evidence: ev, References: []string{"https://www.rfc-editor.org/rfc/rfc7505"},
			})
			continue
		}
		_, nx, err := c.indirizzi(ctx, t)
		if err != nil {
			e.errore("mx", t, err)
			return
		}
		if nx {
			ev["state"] = statoNXDomain
			e.finding("mx", t, statoNXDomain, plugincontract.Finding{
				Asset: host, Kind: kindDangling, Key: "mx/" + t, Severity: plugincontract.SeverityLow,
				Title:    fmt.Sprintf("MX verso un nome inesistente: %s", t),
				Detail:   fmt.Sprintf("Il record MX di %s punta a %s, che non esiste: la posta non viene consegnata, e se il nome viene creato da chi controlla %s la riceve. Togliere il record o correggerlo; se il dominio non riceve posta, usare un null MX (RFC 7505).", host, t, dom),
				Evidence: ev, References: []string{"https://www.rfc-editor.org/rfc/rfc7505"},
			})
			continue
		}
		e.riga("mx", t, statoOK, "dominio registrato, nome risolto")
	}
	if n == 0 {
		e.riga("mx", "", statoSaltato, "nessun record MX")
	}
}
