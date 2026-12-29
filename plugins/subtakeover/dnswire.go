package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"go-va-continous-scanner/plugins/netguard"
)

// interroga manda la query via UDP e, se la risposta e' troncata, la ripete
// via TCP.
func (r *risolutoreDNS) interroga(ctx context.Context, nome string, tipo dnsmessage.Type) (risposta, error) {
	n, err := dnsmessage.NewName(nome + ".")
	if err != nil {
		return risposta{}, fmt.Errorf("nome non valido per una query DNS")
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	opt := dnsmessage.Resource{Body: &dnsmessage.OPTResource{}}
	_ = opt.Header.SetEDNS0(4096, dnsmessage.RCodeSuccess, false)
	msg := dnsmessage.Message{
		Header:      dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions:   []dnsmessage.Question{{Name: n, Type: tipo, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{opt},
	}
	query, err := msg.Pack()
	if err != nil {
		return risposta{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	grezza, err := scambia(ctx, r.dial, "udp", r.server, query)
	if err != nil {
		return risposta{}, pulisciDNS(err)
	}
	risp, troncata, err := interpreta(grezza, id)
	if err != nil || !troncata {
		return risp, err
	}
	grezza, err = scambia(ctx, r.dial, "tcp", r.server, query)
	if err != nil {
		return risposta{}, pulisciDNS(err)
	}
	risp, _, err = interpreta(grezza, id)
	return risp, err
}

// pulisciDNS riduce gli errori di rete a un messaggio breve.
func pulisciDNS(err error) error {
	if errors.Is(err, netguard.ErrBloccato) {
		return fmt.Errorf("resolver %w", netguard.ErrBloccato)
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return errors.New("il resolver non ha risposto in tempo")
	}
	return fmt.Errorf("query DNS fallita: %s", tronca(err.Error(), 200))
}

// scambia invia la query e legge la risposta. Su TCP i messaggi hanno un
// prefisso di due byte con la lunghezza (RFC 1035, 4.2.2).
func scambia(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), network, server string, query []byte) ([]byte, error) {
	conn, err := dial(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// La connessione si chiude anche se il contesto viene annullato prima
	// della scadenza.
	fermo := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer fermo()
	if network == "udp" {
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		buf := make([]byte, maxRispostaDNS)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}
	pref := make([]byte, 2, 2+len(query))
	binary.BigEndian.PutUint16(pref, uint16(len(query)))
	if _, err := conn.Write(append(pref, query...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, pref[:2]); err != nil {
		return nil, err
	}
	buf := make([]byte, binary.BigEndian.Uint16(pref[:2]))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// interpreta estrae CNAME e indirizzi dalla sezione answer.
func interpreta(grezza []byte, id uint16) (risposta, bool, error) {
	out := risposta{cname: map[string]string{}, indirizzi: map[string][]string{}}
	var p dnsmessage.Parser
	h, err := p.Start(grezza)
	if err != nil {
		return out, false, fmt.Errorf("risposta DNS non interpretabile")
	}
	if h.ID != id || !h.Response {
		return out, false, errors.New("risposta DNS non corrispondente alla query")
	}
	if h.Truncated {
		return out, true, nil
	}
	out.rcode = h.RCode
	if err := p.SkipAllQuestions(); err != nil {
		return out, false, fmt.Errorf("risposta DNS non interpretabile")
	}
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return out, false, fmt.Errorf("risposta DNS non interpretabile")
		}
		proprietario := normalizzaNomeDNS(rh.Name.String())
		switch rh.Type {
		case dnsmessage.TypeCNAME:
			c, err := p.CNAMEResource()
			if err != nil {
				return out, false, fmt.Errorf("record CNAME non interpretabile")
			}
			out.cname[proprietario] = normalizzaNomeDNS(c.CNAME.String())
		case dnsmessage.TypeA:
			a, err := p.AResource()
			if err != nil {
				return out, false, fmt.Errorf("record A non interpretabile")
			}
			aggiungiIndirizzo(out.indirizzi, proprietario, netip.AddrFrom4(a.A).String())
		case dnsmessage.TypeAAAA:
			a, err := p.AAAAResource()
			if err != nil {
				return out, false, fmt.Errorf("record AAAA non interpretabile")
			}
			aggiungiIndirizzo(out.indirizzi, proprietario, netip.AddrFrom16(a.AAAA).String())
		default:
			if err := p.SkipAnswer(); err != nil {
				return out, false, fmt.Errorf("risposta DNS non interpretabile")
			}
		}
	}
	return out, false, nil
}

func aggiungiIndirizzo(m map[string][]string, nome, ip string) {
	if len(m[nome]) < maxIndirizziPerNome {
		m[nome] = append(m[nome], ip)
	}
}
