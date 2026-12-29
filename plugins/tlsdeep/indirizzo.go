package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

func (e *esame) esaminaIndirizzo(ctx context.Context, ip netip.Addr, ep *esitoPorta) *esitoIndirizzo {
	ei := &esitoIndirizzo{IP: ip.String(), Versioni: map[string]*esitoVersione{}}
	s := &sessione{e: e, ip: ip, porta: ep.Porta, servizio: ep.Servizio}
	defer func() { ei.Handshake = s.usati }()

	fallisci := func(err error) *esitoIndirizzo {
		msg := pulisci(err)
		switch {
		case errors.Is(err, errBudget):
			msg = fmt.Sprintf("enumerazione parziale: %s (%d, max_handshakes)", errBudget, e.o.MaxHS)
		case errors.Is(err, ErrStartTLS):
			msg = "STARTTLS: " + msg
		}
		ei.Errore = msg
		e.incompleta(fmt.Sprintf("%s:%d: %s", ip, ep.Porta, msg))
		e.riga(ep.Porta, ip.String(), "scan", "error", "", msg)
		return ei
	}

	for _, v := range e.o.Versioni {
		ev, err := e.enumera(ctx, s, v)
		if err != nil {
			return fallisci(err)
		}
		ei.Versioni[nomiVersione[v]] = ev
		dett := "non accettata"
		esito := "rejected"
		if ev.Accettata {
			esito = "accepted"
			dett = fmt.Sprintf("%d suite", len(ev.Suite))
			if ev.OrdineServer != nil {
				if *ev.OrdineServer {
					dett += ", ordine del server"
				} else {
					dett += ", ordine del client"
				}
			}
		}
		e.riga(ep.Porta, ip.String(), nomiVersione[v], esito, "", dett)
	}
	if s.timeout > 0 {
		ei.Avvisi = append(ei.Avvisi, fmt.Sprintf("%d ClientHello senza risposta entro il timeout, contati come rifiuti", s.timeout))
	}

	if e.o.JARM && !conStartTLS(ep.Servizio) {
		nome := e.o.SNI
		if nome == "" {
			nome = ip.String()
		}
		j, _, err := CalcolaJARM(func() (net.Conn, error) { return s.apri(ctx) }, nome, e.o.TimeoutHS, nil)
		if errors.Is(err, errBudget) {
			return fallisci(err)
		}
		if err != nil {
			ei.Avvisi = append(ei.Avvisi, "JARM non calcolato: "+pulisci(err))
		} else {
			ei.JARM = j
			e.riga(ep.Porta, ip.String(), "jarm", "computed", "", j)
		}
	}

	if e.o.Revoca || e.o.SSLBL {
		c, err := s.apri(ctx)
		if err != nil {
			return fallisci(err)
		}
		catena, staple, err := certificatoDi(c, e.o.SNI, e.o.TimeoutHS)
		c.Close()
		if err != nil {
			return fallisci(fmt.Errorf("certificato non letto: %s", pulisci(err)))
		}
		ei.SHA1 = improntaSHA1(catena[0])
		if e.o.Revoca {
			r, err := ControllaRevoca(ctx, catena, staple, e.crl, adesso())
			if err != nil {
				return fallisci(fmt.Errorf("revoca non verificata: %s", pulisci(err)))
			}
			ei.Revoca = &r
			e.riga(ep.Porta, ip.String(), "revocation", r.Stato, "", strings.TrimSpace(r.Metodo+" "+r.Fonte))
		}
		if e.o.SSLBL {
			l, err := e.elencoSSLBL(ctx)
			if err != nil {
				return fallisci(err)
			}
			if motivo, ok := l[ei.SHA1]; ok {
				ei.SSLBL = "listed: " + motivo
			} else {
				ei.SSLBL = "not-listed"
			}
		}
	}
	return ei
}

func (e *esame) elencoSSLBL(ctx context.Context) (map[string]string, error) {
	if !e.sslblFatto {
		e.sslblFatto = true
		e.sslbl, e.sslblErr = elencoSSLBL(ctx, e.o.ChiaveSSLBL)
	}
	return e.sslbl, e.sslblErr
}

// enumera trova le suite accettate in una versione: offre tutte quelle del
// catalogo, toglie quella scelta dal server e ripete finche' il server
// rifiuta. Con due o piu' suite, un ClientHello con l'ordine rovesciato dice
// se il server impone il proprio.
func (e *esame) enumera(ctx context.Context, s *sessione, v uint16) (*esitoVersione, error) {
	ev := &esitoVersione{}
	var offerte []uint16
	if v == verTLS13 {
		for _, x := range suite13 {
			offerte = append(offerte, x.ID)
		}
	} else {
		for _, x := range catalogo {
			offerte = append(offerte, x.ID)
		}
	}
	for len(offerte) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r, err := s.hello(ctx, v, offerte)
		if err != nil {
			return nil, err
		}
		if r.Esito != esitoAccettato || r.Versione != v {
			break
		}
		i := indice(offerte, r.Suite)
		if i < 0 {
			// Il server ha scelto una suite che non era offerta: si ferma qui,
			// e il risultato lo dice.
			ev.Suite = append(ev.Suite, nomeSuite(r.Suite)+" (non offerta)")
			break
		}
		ev.Accettata = true
		ev.ids = append(ev.ids, r.Suite)
		ev.Suite = append(ev.Suite, nomeSuite(r.Suite))
		offerte = append(offerte[:i], offerte[i+1:]...)
	}
	if len(ev.ids) >= 2 {
		rovescio := make([]uint16, len(ev.ids))
		for i, x := range ev.ids {
			rovescio[len(ev.ids)-1-i] = x
		}
		r, err := s.hello(ctx, v, rovescio)
		if err != nil {
			return nil, err
		}
		if r.Esito == esitoAccettato {
			server := r.Suite == ev.ids[0]
			if server || r.Suite == rovescio[0] {
				ev.OrdineServer = &server
			}
		}
	}
	return ev, nil
}

func indice(l []uint16, x uint16) int {
	for i, y := range l {
		if y == x {
			return i
		}
	}
	return -1
}
