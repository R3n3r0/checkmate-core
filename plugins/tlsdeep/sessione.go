package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// sessione e' l'esame di un indirizzo su una porta: tiene il conto degli
// handshake.
type sessione struct {
	e        *esame
	ip       netip.Addr
	porta    int
	servizio string
	usati    int
	timeout  int
}

// apri apre una connessione pronta per il ClientHello, se il tetto lo
// permette.
func (s *sessione) apri(ctx context.Context) (net.Conn, error) {
	if s.usati >= s.e.o.MaxHS {
		return nil, errBudget
	}
	if s.usati > 0 && s.e.o.Pausa > 0 {
		t := time.NewTimer(s.e.o.Pausa)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
	s.usati++
	d := netguard.Dialer(s.e.o.TimeoutHS)
	// L'IP e' uno di quelli del nome esaminato: con gli ambiti
	// dell'esecuzione conta il nome.
	c, err := d.DialContext(netguard.PerNome(ctx, s.e.host, s.ip), "tcp", netip.AddrPortFrom(s.ip, uint16(s.porta)).String())
	if err != nil {
		return nil, err
	}
	if err := startTLS(c, s.servizio, s.e.o.TimeoutHS); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// hello manda un ClientHello e ne ritorna la risposta. Un timeout dopo il
// ClientHello vale come rifiuto (alcuni server non rispondono alle versioni
// che non conoscono), ma viene contato.
func (s *sessione) hello(ctx context.Context, versione uint16, suite []uint16) (rispostaHello, error) {
	c, err := s.apri(ctx)
	if err != nil {
		return rispostaHello{}, err
	}
	defer c.Close()
	r, err := inviaHello(ctx, c, costruisciHello(versione, suite, s.e.o.SNI), s.e.o.TimeoutHS)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil {
			s.timeout++
			return rispostaHello{Esito: esitoRifiutato}, nil
		}
		if ctx.Err() != nil {
			return rispostaHello{}, ctx.Err()
		}
		// Un errore di protocollo dopo il ClientHello: il server non parla
		// questa versione.
		return rispostaHello{Esito: esitoRifiutato}, nil
	}
	return r, nil
}
