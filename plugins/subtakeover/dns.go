package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"go-va-continous-scanner/plugins/netguard"
)

// Risoluzione e' cio' che serve sapere di un nome: la catena dei CNAME e
// dove finisce.
type Risoluzione struct {
	// Catena sono i target CNAME in ordine, senza il nome di partenza.
	Catena []string
	// NXDomain: l'ultimo nome della catena (o il nome stesso, se la catena
	// e' vuota) non esiste.
	NXDomain bool
	// Indirizzi dell'ultimo nome, se ne ha.
	Indirizzi []string
}

// Risolutore risolve un nome seguendo i CNAME. I test lo sostituiscono con uno
// finto: nessuna query DNS vera durante i test.
type Risolutore interface {
	Risolvi(ctx context.Context, nome string) (Risoluzione, error)
}

// nuovoRisolutore e' il risolutore di produzione. server e' ip:porta.
var nuovoRisolutore = func(server string, timeout time.Duration) Risolutore {
	return &risolutoreDNS{server: server, timeout: timeout, dial: netguard.Dialer(timeout).DialContext}
}

const (
	// maxCatena e' la lunghezza massima di una catena CNAME: oltre e' quasi
	// sempre un loop.
	maxCatena = 10
	// maxDomande limita le query per nome.
	maxDomande          = 6
	maxRispostaDNS      = 65535
	maxIndirizziPerNome = 16
)

// risolutoreDNS interroga un resolver ricorsivo con query costruite a mano:
// net.Resolver non dice dove finisce una catena CNAME che porta a un
// NXDOMAIN, che e' proprio il caso da riconoscere.
type risolutoreDNS struct {
	server  string
	timeout time.Duration
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
}

// risposta e' la parte di un messaggio DNS che serve.
type risposta struct {
	rcode     dnsmessage.RCode
	cname     map[string]string
	indirizzi map[string][]string
}

func (r *risolutoreDNS) Risolvi(ctx context.Context, nome string) (Risoluzione, error) {
	var out Risoluzione
	corrente := normalizzaNomeDNS(nome)
	visti := map[string]bool{corrente: true}
	tipo := dnsmessage.TypeA
	for domande := 0; domande < maxDomande; domande++ {
		risp, err := r.interroga(ctx, corrente, tipo)
		if err != nil {
			return out, err
		}
		progresso := false
		for {
			t, ok := risp.cname[corrente]
			if !ok {
				break
			}
			if visti[t] {
				return out, fmt.Errorf("catena CNAME circolare")
			}
			if len(out.Catena) >= maxCatena {
				return out, fmt.Errorf("catena CNAME oltre %d nomi", maxCatena)
			}
			visti[t] = true
			out.Catena = append(out.Catena, t)
			corrente = t
			progresso = true
		}
		if ind := risp.indirizzi[corrente]; len(ind) > 0 {
			out.Indirizzi = ind
			return out, nil
		}
		switch risp.rcode {
		case dnsmessage.RCodeNameError:
			// Con una catena l'rcode vale per l'ultimo nome (RFC 6604).
			out.NXDomain = true
			return out, nil
		case dnsmessage.RCodeSuccess:
		default:
			return out, fmt.Errorf("il resolver ha risposto %s", strings.TrimPrefix(risp.rcode.String(), "RCode"))
		}
		if progresso {
			// Il resolver non ha seguito la catena fino in fondo: si chiede
			// l'ultimo nome.
			tipo = dnsmessage.TypeA
			continue
		}
		if tipo == dnsmessage.TypeAAAA {
			// Il nome esiste ma non ha indirizzi (NODATA).
			return out, nil
		}
		tipo = dnsmessage.TypeAAAA
	}
	return out, fmt.Errorf("risoluzione non conclusa dopo %d query", maxDomande)
}

// normalizzaNomeDNS porta un nome in minuscolo senza punto finale.
func normalizzaNomeDNS(n string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
}
