package main

import (
	"context"
	"fmt"
	"net/netip"
)

// sondaIndirizzi enumera gli indirizzi dei prefissi piccoli (quando ptr o tls
// sono attivi), esegue le sonde e torna gli indirizzi, le sonde (per i
// contatori) e i messaggi di incompletezza nello stesso ordine dell'originale.
func sondaIndirizzi(ctx context.Context, o opzioni, resolver string, prefissi []*prefisso, idx etichettatore) (indirizzi []*indirizzo, snd *sonde, incompleti []string) {
	sondare := o.ptr || o.tls
	perIP := map[netip.Addr]*indirizzo{}
	totale := 0
	for _, p := range prefissi {
		if !sondare || !enumerabile(p.Pref, o.ptrMax) {
			continue
		}
		totale += dimensione(p.Pref)
	}
	if totale > o.maxIP {
		incompleti = append(incompleti, fmt.Sprintf("%d indirizzi da enumerare, oltre max_ips (%d): abbassa ptr_max_prefix o alza max_ips", totale, o.maxIP))
	} else if sondare {
		indirizzi = enumera(prefissi, o.ptrMax, idx, perIP)
	}
	if o.tls && len(indirizzi) > o.maxTLS {
		incompleti = append(incompleti, fmt.Sprintf("%d indirizzi per l'handshake TLS, oltre max_tls (%d): i SAN non sono stati letti", len(indirizzi), o.maxTLS))
	}
	snd = &sonde{
		o: o, resolver: resolver, dns: nuovoInterrogatore(o.resolver != "", o.timeoutQ),
		tls: o.tls && len(indirizzi) <= o.maxTLS,
	}
	if len(indirizzi) > 0 && (o.ptr || snd.tls) {
		snd.esegui(ctx, indirizzi)
	}
	ptrErrati := 0
	for _, a := range indirizzi {
		if a.errore != "" {
			ptrErrati++
			if ptrErrati <= 5 {
				incompleti = append(incompleti, a.IP.String()+": "+a.errore)
			}
		}
	}
	if ptrErrati > 5 {
		incompleti = append(incompleti, fmt.Sprintf("altri %d PTR non conclusi", ptrErrati-5))
	}
	if err := ctx.Err(); err != nil {
		incompleti = append(incompleti, "tempo esaurito prima della fine del controllo")
	}
	return indirizzi, snd, incompleti
}

// enumera elenca gli indirizzi dei prefissi enumerabili, marcandone l'origine
// e deduplicando per IP in perIP.
func enumera(prefissi []*prefisso, ptrMax int, idx etichettatore, perIP map[netip.Addr]*indirizzo) []*indirizzo {
	var indirizzi []*indirizzo
	for _, p := range prefissi {
		if !enumerabile(p.Pref, ptrMax) {
			continue
		}
		p.Enumera = true
		for ip := p.Pref.Addr(); p.Pref.Contains(ip); ip = ip.Next() {
			a := perIP[ip]
			if a == nil {
				a = &indirizzo{IP: ip, Prefisso: p.Pref.String(), Cloud: etichettaDi(idx, ip)}
				perIP[ip] = a
				indirizzi = append(indirizzi, a)
			}
			a.Semi = aggiungiUnico(a.Semi, p.Seme)
			if !ip.Next().IsValid() {
				break
			}
		}
	}
	return indirizzi
}
