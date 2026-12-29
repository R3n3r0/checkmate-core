package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// deleghe trova i nameserver delegati per nome, se nome e' l'apice di una
// zona. Se il resolver risponde SERVFAIL (la delega e' rotta: proprio il
// caso da trovare) gli NS si leggono dal referral dei nameserver della zona
// madre, con una query non ricorsiva.
func (c *controllore) deleghe(ctx context.Context, nome string) ([]string, string, error) {
	m, err := c.chiedi(ctx, nome, dns.TypeNS)
	if err != nil {
		return nil, "", err
	}
	switch m.Rcode {
	case dns.RcodeSuccess:
		if haCNAME(m, nome) {
			return nil, "", nil
		}
		return recordNS(m.Answer, nome), "resolver", nil
	case dns.RcodeNameError:
		return nil, "", nil
	case dns.RcodeServerFailure, dns.RcodeRefused:
	default:
		return nil, "", fmt.Errorf("il resolver ha risposto %s", dns.RcodeToString[m.Rcode])
	}
	// Zona madre: il primo antenato con NS propri.
	parti := strings.Split(nome, ".")
	for i := 1; i < len(parti); i++ {
		madre := strings.Join(parti[i:], ".")
		mm, err := c.chiedi(ctx, madre, dns.TypeNS)
		if err != nil {
			return nil, "", err
		}
		nsMadre := recordNS(mm.Answer, madre)
		if mm.Rcode != dns.RcodeSuccess || len(nsMadre) == 0 {
			continue
		}
		for _, ns := range nsMadre[:min(len(nsMadre), 3)] {
			ind, _, err := c.indirizzi(ctx, ns)
			if err != nil || len(ind) == 0 {
				continue
			}
			r, err := c.autoritativo.Chiedi(ctx, net.JoinHostPort(ind[0].String(), portaNS), nome, dns.TypeNS, false)
			if err != nil {
				continue
			}
			if l := recordNS(r.Ns, nome); len(l) > 0 {
				return l, "referral:" + madre, nil
			}
			if l := recordNS(r.Answer, nome); len(l) > 0 {
				return l, "referral:" + madre, nil
			}
			if r.Rcode == dns.RcodeNameError {
				return nil, "", nil
			}
		}
		return nil, "", fmt.Errorf("delega non leggibile: il resolver risponde SERVFAIL e i nameserver di %s non danno il referral", madre)
	}
	return nil, "", fmt.Errorf("delega non leggibile: nessuna zona madre trovata")
}

// indirizzi risolve gli A/AAAA di un nome. nx=true se il nome non esiste.
func (c *controllore) indirizzi(ctx context.Context, nome string) ([]netip.Addr, bool, error) {
	var out []netip.Addr
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		m, err := c.chiedi(ctx, nome, t)
		if err != nil {
			return nil, false, err
		}
		if m.Rcode == dns.RcodeNameError {
			return nil, true, nil
		}
		out = append(out, indirizziDi(m, nome, false)...)
	}
	return out, false, nil
}

// autorevole chiede il SOA della zona a un nameserver, senza ricorsione.
func (c *controllore) autorevole(ctx context.Context, zona string, ind []netip.Addr) (string, string) {
	nota := ""
	for _, ip := range ind[:min(len(ind), 2)] {
		if err := netguard.Verifica(ip); err != nil {
			nota = "indirizzo bloccato da netguard"
			continue
		}
		r, err := c.autoritativo.Chiedi(ctx, net.JoinHostPort(ip.String(), portaNS), zona, dns.TypeSOA, false)
		if err != nil {
			nota = err.Error()
			continue
		}
		if r.Rcode == dns.RcodeSuccess && r.Authoritative {
			return statoOK, "risponde con autorita'"
		}
		return statoLame, fmt.Sprintf("risponde %s senza autorita' per la zona", dns.RcodeToString[r.Rcode])
	}
	return statoNonRisponde, nota
}

func (c *controllore) controllaNS(ctx context.Context, host string, e *esitoNome) {
	nss, fonte, err := c.deleghe(ctx, host)
	if err != nil {
		e.errore("ns", "", err)
		return
	}
	if len(nss) == 0 {
		e.riga("ns", "", statoSaltato, "il nome non e' l'apice di una zona delegata")
		return
	}
	type esitoNS struct {
		ns, stato, nota string
		reg             statoReg
	}
	esiti := make([]esitoNS, 0, len(nss))
	rotti := 0
	for _, ns := range nss {
		reg := c.registrazione(ctx, Registrabile(ns))
		if reg.err != nil {
			e.errore("ns", ns, reg.err)
			return
		}
		x := esitoNS{ns: ns, reg: reg}
		switch reg.Stato {
		case regNonRegistrato, regScaduto:
			x.stato = reg.Stato
		default:
			ind, nx, err := c.indirizzi(ctx, ns)
			switch {
			case err != nil:
				e.errore("ns", ns, err)
				return
			case nx || len(ind) == 0:
				x.stato, x.nota = statoIrrisolvibile, "il nome del nameserver non ha indirizzi"
			default:
				x.stato, x.nota = c.autorevole(ctx, host, ind)
			}
		}
		if x.stato == statoLame || x.stato == statoIrrisolvibile {
			rotti++
		}
		esiti = append(esiti, x)
	}
	// Una delega con tutti i nameserver rotti e' orfana: la zona puo' essere
	// ricreata presso il provider DNS da chi ottiene gli stessi server.
	orfana := rotti == len(esiti)
	for _, x := range esiti {
		ev := map[string]any{"zone": host, "nameserver": x.ns, "state": x.stato, "nameservers": nss, "source": fonte, "registrable_domain": Registrabile(x.ns)}
		switch x.stato {
		case regNonRegistrato, regScaduto:
			x.reg.evidenza(ev)
			cosa := "non e' registrato"
			if x.stato == regScaduto {
				cosa = "e' scaduto o in cancellazione"
			}
			e.finding("ns", x.ns, x.stato, plugincontract.Finding{
				Asset: host, Kind: kindDangling, Key: "ns/" + x.ns, Severity: plugincontract.SeverityHigh,
				Title: fmt.Sprintf("Nameserver %s delegato con un dominio che %s", x.ns, cosa),
				Detail: fmt.Sprintf("La zona %s e' delegata a %s, il cui dominio %s %s: chi lo registra risponde per tutta la zona (record web, posta, certificati). "+
					"Togliere subito il nameserver dalla delega presso il registrar o la zona madre, poi verificare gli altri.", host, x.ns, Registrabile(x.ns), cosa),
				Evidence: ev, References: riferimentiNS,
			})
		case statoLame, statoIrrisolvibile:
			sev := plugincontract.SeverityLow
			titolo := fmt.Sprintf("Nameserver %s delegato ma non autoritativo", x.ns)
			dettaglio := fmt.Sprintf("La zona %s e' delegata a %s, che non risponde con autorita' per essa (%s). Gli altri nameserver della delega rispondono: correggere la delega.", host, x.ns, x.nota)
			if orfana {
				sev = plugincontract.SeverityHigh
				titolo = fmt.Sprintf("Delega orfana: %s non serve piu' la zona %s", x.ns, host)
				dettaglio = fmt.Sprintf("Nessuno dei nameserver delegati per %s risponde con autorita' (%s per %s). "+
					"Succede quando la zona e' stata cancellata presso il provider DNS (Route 53, Azure DNS, Cloud DNS) ma la delega e' rimasta: chi ricrea la zona sugli stessi server ne prende il controllo. "+
					"Togliere la delega dalla zona madre, o ricreare la zona.", host, x.nota, x.ns)
			}
			ev["orphaned_delegation"] = orfana
			e.finding("ns", x.ns, x.stato, plugincontract.Finding{
				Asset: host, Kind: kindDangling, Key: "ns/" + x.ns, Severity: sev,
				Title: titolo, Detail: dettaglio, Evidence: ev, References: riferimentiNS,
			})
		default:
			e.riga("ns", x.ns, x.stato, x.nota)
		}
	}
}

var riferimentiNS = []string{
	"https://www.cisa.gov/news-events/directives/emergency-directive-19-01",
	"https://developer.mozilla.org/en-US/docs/Web/Security/Subdomain_takeovers",
}
