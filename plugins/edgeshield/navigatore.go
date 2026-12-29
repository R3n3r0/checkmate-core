package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"

	"go-va-continous-scanner/plugins/enrich"
)

func (e *esame) esaminaNome(ctx context.Context, nome string) *esitoNome {
	n := &esitoNome{Host: nome, Indirizzi: []string{}}
	dctx, cancel := context.WithTimeout(ctx, timeoutDNS)
	cname, err := e.ris.LookupCNAME(dctx, nome)
	cancel()
	if err != nil && !nonTrovato(err) {
		n.Stato, n.Errore = "error", enrich.ErroreDNS(err)
		e.incompleta(nome + ": " + n.Errore)
		return n
	}
	if c := strings.TrimSuffix(strings.ToLower(cname), "."); c != "" && c != nome {
		n.CNAME = c
	}
	dctx, cancel = context.WithTimeout(ctx, timeoutDNS)
	ind, err := e.ris.LookupNetIP(dctx, "ip", nome)
	cancel()
	if err != nil {
		if nonTrovato(err) {
			n.Stato = "nxdomain"
			return n
		}
		n.Stato, n.Errore = "error", enrich.ErroreDNS(err)
		e.incompleta(nome + ": " + n.Errore)
		return n
	}
	sort.Slice(ind, func(i, j int) bool { return ind[i].Less(ind[j]) })
	if len(ind) > maxIndirizzi {
		ind = ind[:maxIndirizzi]
	}
	if len(ind) == 0 {
		n.Stato = "nxdomain"
		return n
	}

	segnali := map[string]*segnale{}
	segna := func(id, da string) {
		p := providerDi(id)
		if p == nil {
			return
		}
		s, ok := segnali[id]
		if !ok {
			s = &segnale{Provider: id, Nome: p.Nome, WAF: p.WAF}
			segnali[id] = s
		}
		if !contiene(s.Da, da) {
			s.Da = append(s.Da, da)
		}
	}
	if id := daCNAME(n.CNAME); id != "" {
		segna(id, "cname")
	}
	perIP := map[netip.Addr]string{}
	for _, ip := range ind {
		ip = ip.Unmap()
		n.Indirizzi = append(n.Indirizzi, ip.String())
		if id := e.iv.Edge(ip); id != "" {
			perIP[ip] = id
			segna(id, "ip")
		}
	}

	// La risposta dell'edge: una GET / sul primo indirizzo. Un nome che non
	// risponde non ha header da leggere, ne' una pagina da confrontare.
	r, err := e.richiesta(ctx, nome, ind[0])
	if err == nil {
		n.Edge0 = r
		for id, h := range daHeader(r.header) {
			segna(id, "header:"+h)
		}
	}

	for _, p := range catalogoProvider {
		if s, ok := segnali[p.ID]; ok {
			n.Provider = append(n.Provider, s)
		}
	}
	for _, ip := range ind {
		if _, ok := perIP[ip.Unmap()]; ok {
			n.Edge = append(n.Edge, ip.Unmap().String())
		} else {
			n.Diretti = append(n.Diretti, ip.Unmap().String())
		}
	}
	switch {
	case len(n.Provider) > 0:
		n.Stato = "protected"
	case n.Edge0 == nil:
		n.Stato, n.Errore = "unreachable", pulisci(err)
	default:
		n.Stato = "unprotected"
	}
	return n
}

func nonTrovato(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
