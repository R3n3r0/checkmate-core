package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// maxRispostaDNS e' la dimensione massima di una risposta letta: quella
// annunciata in EDNS0 per UDP, e il massimo del protocollo su TCP.
const maxRispostaDNS = 65535

// queryCAA manda una query CAA via UDP e, se la risposta e' troncata, la
// ripete via TCP.
func queryCAA(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), server, nome string) ([]RecordCAA, error) {
	n, err := dnsmessage.NewName(assoluto(nome))
	if err != nil {
		return nil, fmt.Errorf("nome non valido per la query CAA: %w", err)
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])

	opt := dnsmessage.Resource{Body: &dnsmessage.OPTResource{}}
	_ = opt.Header.SetEDNS0(4096, dnsmessage.RCodeSuccess, false)
	msg := dnsmessage.Message{
		Header:      dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions:   []dnsmessage.Question{{Name: n, Type: dnsmessage.Type(tipoCAA), Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{opt},
	}
	query, err := msg.Pack()
	if err != nil {
		return nil, err
	}

	risposta, err := scambia(ctx, dial, "udp", server, query)
	if err != nil {
		return nil, err
	}
	rec, troncata, err := interpretaCAA(risposta, id)
	if err != nil || !troncata {
		return rec, err
	}
	risposta, err = scambia(ctx, dial, "tcp", server, query)
	if err != nil {
		return nil, err
	}
	rec, _, err = interpretaCAA(risposta, id)
	return rec, err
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
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeoutDefault))
	}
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

// interpretaCAA estrae i record CAA dalla risposta. Un NXDOMAIN o una
// risposta senza CAA danno un elenco vuoto; gli altri rcode sono errori.
func interpretaCAA(risposta []byte, id uint16) ([]RecordCAA, bool, error) {
	var p dnsmessage.Parser
	h, err := p.Start(risposta)
	if err != nil {
		return nil, false, fmt.Errorf("risposta DNS non interpretabile: %w", err)
	}
	if h.ID != id || !h.Response {
		return nil, false, errors.New("risposta DNS non corrispondente alla query")
	}
	if h.Truncated {
		return nil, true, nil
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
	default:
		return nil, false, fmt.Errorf("query CAA: il server ha risposto %s", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, false, err
	}
	var out []RecordCAA
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, false, err
		}
		if rh.Type != dnsmessage.Type(tipoCAA) {
			if err := p.SkipAnswer(); err != nil {
				return nil, false, err
			}
			continue
		}
		u, err := p.UnknownResource()
		if err != nil {
			return nil, false, err
		}
		if c, ok := decodificaCAA(u.Data); ok {
			out = append(out, c)
		}
	}
	return out, false, nil
}

// decodificaCAA legge il formato di RFC 8659, 4.1: flag, lunghezza del tag,
// tag, valore.
func decodificaCAA(d []byte) (RecordCAA, bool) {
	if len(d) < 2 {
		return RecordCAA{}, false
	}
	lt := int(d[1])
	if lt == 0 || 2+lt > len(d) {
		return RecordCAA{}, false
	}
	return RecordCAA{
		Flag:   d[0],
		Tag:    strings.ToLower(string(d[2 : 2+lt])),
		Valore: tronca(string(d[2+lt:]), maxValore),
	}, true
}
