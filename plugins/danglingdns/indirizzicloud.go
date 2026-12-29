package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/cloudranges"
	"go-va-continous-scanner/plugins/netguard"
)

func (c *controllore) controllaA(ctx context.Context, host string, e *esitoNome) {
	var ips []netip.Addr
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		m, err := c.chiedi(ctx, host, t)
		if err != nil {
			e.errore("a", "", err)
			return
		}
		switch m.Rcode {
		case dns.RcodeSuccess:
		case dns.RcodeNameError, dns.RcodeServerFailure:
			e.riga("a", "", statoSaltato, "il nome non risolve ("+dns.RcodeToString[m.Rcode]+")")
			return
		default:
			e.errore("a", "", fmt.Errorf("il resolver ha risposto %s", dns.RcodeToString[m.Rcode]))
			return
		}
		if haCNAME(m, host) {
			// Un CNAME e' di subdomain-takeover.
			e.riga("a", "", statoSaltato, "il nome e' un CNAME: vedi subdomain-takeover")
			return
		}
		ips = append(ips, indirizziDi(m, host, true)...)
	}
	if len(ips) == 0 {
		e.riga("a", "", statoSaltato, "nessun record A/AAAA")
		return
	}
	for _, ip := range ips {
		t := ip.String()
		if c.nelleReti(ip) || c.assetCloud[ip] {
			e.riga("a", t, statoNoto, "IP nell'inventario cloud o nelle reti dichiarate")
			continue
		}
		var et *cloudranges.Etichetta
		for _, x := range c.cloud.Cerca(ip) {
			if c.provider[x.Provider] {
				x := x
				et = &x
				break
			}
		}
		if et == nil {
			e.riga("a", t, statoFuoriCloud, "IP fuori dagli elenchi dei provider cloud scelti")
			continue
		}
		risponde, bloccato := false, error(nil)
		for _, p := range c.porte {
			// L'IP e' un record A/AAAA del nome: con gli ambiti
			// dell'esecuzione conta il nome.
			ok, err := sondaTCP(netguard.PerNome(ctx, host, ip), ip, p, c.timeoutQuery)
			if err != nil {
				bloccato = err
				break
			}
			if ok {
				risponde = true
				break
			}
		}
		if bloccato != nil {
			e.riga("a", t, "error", "connessione bloccata da netguard")
			continue
		}
		if ctx.Err() != nil {
			e.errore("a", t, errors.New("tempo scaduto"))
			return
		}
		if risponde {
			e.riga("a", t, statoRaggiungibile, fmt.Sprintf("IP %s raggiungibile", et.Provider))
			continue
		}
		ev := map[string]any{"ip": t, "provider": et.Provider, "prefix": et.Prefisso, "ports_probed": c.porte, "reachable": false}
		if et.Servizio != "" {
			ev["service"] = et.Servizio
		}
		if et.Regione != "" {
			ev["region"] = et.Regione
		}
		e.finding("a", t, statoDangling, plugincontract.Finding{
			Asset: host, Kind: kindDangling, Key: "a/" + t, Severity: plugincontract.SeverityMedium,
			Title: fmt.Sprintf("Record verso un IP %s non in inventario e irraggiungibile: %s", et.Provider, t),
			Detail: fmt.Sprintf("%s punta a %s, un indirizzo %s che non risulta nell'inventario cloud collegato e non risponde su %s. "+
				"Se la risorsa e' stata cancellata l'IP torna al provider, e chi lo ottiene riceve il traffico del nome e puo' farsi rilasciare certificati. "+
				"Verificare se l'IP e' ancora in uso (anche in un account non inventariato) e altrimenti togliere il record.", host, t, et.Provider, testoPorte(c.porte)),
			Evidence: ev, References: []string{"https://www.bishopfox.com/blog/fishing-the-aws-ip-pool-for-dangling-domains"},
		})
	}
}

func (c *controllore) nelleReti(ip netip.Addr) bool {
	for _, p := range c.reti {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func testoPorte(p []int) string {
	s := make([]string, len(p))
	for i, x := range p {
		s[i] = strconv.Itoa(x) + "/tcp"
	}
	return strings.Join(s, ", ")
}
