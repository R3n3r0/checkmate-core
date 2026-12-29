package main

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/miekg/dns"
)

// statoReg e' lo stato di registrazione di un dominio, in cache per run.
type statoReg struct {
	Stato      string
	Confermato string // dns, rdap
	RDAP       esitoRDAP
	err        error
}

type voceReg struct {
	once sync.Once
	v    statoReg
}

// registrazione dice se un dominio registrabile e' registrato. Prima il DNS:
// un dominio delegato (NS in risposta, o SERVFAIL di una delega rotta) e'
// registrato. Solo un NXDOMAIN fa partire RDAP, che distingue un dominio
// libero (404) da uno scaduto o sospeso. Se il registro non offre RDAP vale
// il NXDOMAIN del DNS.
func (c *controllore) registrazione(ctx context.Context, dominio string) statoReg {
	c.muReg.Lock()
	v, ok := c.reg[dominio]
	if !ok {
		v = &voceReg{}
		c.reg[dominio] = v
	}
	c.muReg.Unlock()
	v.once.Do(func() { v.v = c.calcolaRegistrazione(ctx, dominio) })
	return v.v
}

func (c *controllore) calcolaRegistrazione(ctx context.Context, dominio string) statoReg {
	m, err := c.chiedi(ctx, dominio, dns.TypeNS)
	if err != nil {
		return statoReg{err: err}
	}
	if m.Rcode != dns.RcodeNameError {
		// NOERROR (con o senza NS) o SERVFAIL: il registro del TLD conosce
		// il dominio.
		if m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeServerFailure {
			return statoReg{Stato: regRegistrato, Confermato: "dns"}
		}
		return statoReg{err: fmt.Errorf("il resolver ha risposto %s per %s", dns.RcodeToString[m.Rcode], dominio)}
	}
	if c.rdapUsate.Add(1) > c.maxRDAP {
		return statoReg{err: fmt.Errorf("oltre max_rdap (%d) domini da verificare via RDAP", c.maxRDAP)}
	}
	es, err := interrogaRDAP(ctx, c.http, dominio)
	if errors.Is(err, errSenzaRDAP) {
		return statoReg{Stato: regNonRegistrato, Confermato: "dns"}
	}
	if err != nil {
		return statoReg{err: err}
	}
	return statoReg{Stato: es.Stato, Confermato: "rdap", RDAP: es}
}

func (r statoReg) evidenza(ev map[string]any) {
	ev["registration"] = r.Stato
	ev["confirmed_by"] = r.Confermato
	if r.RDAP.Server != "" {
		ev["rdap_server"] = r.RDAP.Server
	}
	if len(r.RDAP.Stati) > 0 {
		ev["rdap_status"] = r.RDAP.Stati
	}
	if r.RDAP.Scadenza != "" {
		ev["expires_at"] = r.RDAP.Scadenza
	}
}
