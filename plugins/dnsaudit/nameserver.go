package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugins/netguard"
)

// nameserver trova i nameserver della zona, i loro indirizzi e chi risponde
// con autorita'. Ritorna false se il resto della verifica non ha senso.
func (a *audit) nameserver(ctx context.Context, res map[string]any, racc *raccolta) ([]*nameserver, bool) {
	rr, err := a.ricorsiva(ctx, a.dominio, dns.TypeNS, false)
	if err != nil {
		racc.fallito("ns", err)
		return nil, false
	}
	visti := map[string]bool{}
	var nomi []string
	for _, r := range rr {
		if n, ok := r.(*dns.NS); ok && strings.EqualFold(n.Hdr.Name, dns.Fqdn(a.dominio)) {
			nome := strings.TrimSuffix(strings.ToLower(n.Ns), ".")
			if nome != "" && !visti[nome] {
				visti[nome] = true
				nomi = append(nomi, nome)
			}
		}
	}
	sort.Strings(nomi)
	if len(nomi) == 0 {
		racc.fallito("ns", fmt.Errorf("%s non ha record NS: non e' l'apice di una zona, o non esiste", a.dominio))
		return nil, false
	}
	res["ns_total"] = len(nomi)
	if len(nomi) > a.opz.maxNS {
		res["ns_truncated"] = true
		nomi = nomi[:a.opz.maxNS]
	}

	var ns []*nameserver
	conIndirizzi, rispondono := 0, 0
	for _, nome := range nomi {
		n := &nameserver{Nome: nome, Indirizzi: []string{}}
		ns = append(ns, n)
		ind, err := a.indirizzi(ctx, nome)
		if err != nil {
			racc.fallito("ns/"+nome, err)
			return ns, false
		}
		for _, ip := range ind {
			n.Indirizzi = append(n.Indirizzi, ip.String())
		}
		if len(ind) == 0 {
			n.Stato, n.Motivo = "unresolved", "il nome del nameserver non ha indirizzi"
			continue
		}
		conIndirizzi++
		a.sondaSOA(ctx, n, ind)
		if n.risponde {
			rispondono++
		}
	}
	res["nameservers"] = ns
	if conIndirizzi > 0 && rispondono == 0 {
		// Nessun nameserver ha risposto: piu' probabile che sia la rete del
		// plugin a non arrivarci che tutti i nameserver giu'.
		racc.fallito("ns", errors.New("nessun nameserver autoritativo raggiungibile"))
		return ns, false
	}
	return ns, true
}

// indirizzi risolve A e AAAA di un nameserver, al massimo maxIndirizziNS.
func (a *audit) indirizzi(ctx context.Context, nome string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, tipo := range []uint16{dns.TypeA, dns.TypeAAAA} {
		rr, err := a.ricorsiva(ctx, nome, tipo, false)
		if err != nil {
			return nil, err
		}
		for _, r := range rr {
			var ip net.IP
			switch v := r.(type) {
			case *dns.A:
				ip = v.A
			case *dns.AAAA:
				ip = v.AAAA
			}
			if addr, ok := netip.AddrFromSlice(ip); ok && len(out) < maxIndirizziNS {
				out = append(out, addr.Unmap())
			}
		}
	}
	return out, nil
}

// sondaSOA chiede il SOA della zona a ogni indirizzo, finche' uno risponde
// con autorita'.
func (a *audit) sondaSOA(ctx context.Context, n *nameserver, ind []netip.Addr) {
	n.Stato, n.Motivo = "unreachable", "nessun indirizzo ha risposto"
	for _, ip := range ind {
		server := net.JoinHostPort(ip.String(), portaNS)
		r, err := a.autoritativa(ctx, server, a.dominio, dns.TypeSOA, false)
		if err != nil {
			if errors.Is(err, netguard.ErrBloccato) {
				n.Motivo = pulisci(err)
			}
			continue
		}
		n.risponde = true
		soa := false
		for _, rr := range r.Answer {
			if _, ok := rr.(*dns.SOA); ok && strings.EqualFold(rr.Header().Name, dns.Fqdn(a.dominio)) {
				soa = true
			}
		}
		if r.Rcode == dns.RcodeSuccess && r.Authoritative && soa {
			n.Stato, n.Motivo, n.buono = "authoritative", "", server
			return
		}
		n.Stato = "lame"
		switch {
		case r.Rcode != dns.RcodeSuccess:
			n.Motivo = fmt.Sprintf("%s risponde %s", ip, dns.RcodeToString[r.Rcode])
		case !r.Authoritative:
			n.Motivo = fmt.Sprintf("%s risponde senza autorita' (flag AA assente)", ip)
		default:
			n.Motivo = fmt.Sprintf("%s risponde senza il SOA della zona", ip)
		}
	}
}
