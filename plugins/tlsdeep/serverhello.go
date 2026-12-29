package main

// Lettura e interpretazione del ServerHello (o dell'alert) in risposta a un
// ClientHello, e l'invio del ClientHello su una connessione gia' aperta.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Esiti di un ClientHello.
const (
	esitoAccettato = "accepted"
	esitoRifiutato = "rejected"
)

// rispostaHello e' cio' che il server ha risposto a un ClientHello.
type rispostaHello struct {
	Esito    string
	Versione uint16
	Suite    uint16
	// HRR: il server ha risposto con una HelloRetryRequest (TLS 1.3): la
	// suite e' comunque scelta.
	HRR   bool
	Alert byte
}

// maxHandshakeServer e' quanto si legge per trovare il ServerHello: il primo
// messaggio di handshake del server, che non supera qualche centinaio di
// byte, ma che puo' arrivare spezzato in piu' record.
const maxHandshakeServer = 64 << 10

// leggiServerHello legge la risposta al ClientHello. Un alert, una chiusura
// o un reset dopo il ClientHello sono un rifiuto; un messaggio che non e' un
// ServerHello e' un errore di protocollo (non e' un server TLS).
func leggiServerHello(c net.Conn) (rispostaHello, error) {
	var hs []byte
	intestazione := make([]byte, 5)
	for {
		if _, err := io.ReadFull(c, intestazione); err != nil {
			if len(hs) == 0 && chiusura(err) {
				return rispostaHello{Esito: esitoRifiutato}, nil
			}
			return rispostaHello{}, err
		}
		tipo := intestazione[0]
		n := int(binary.BigEndian.Uint16(intestazione[3:5]))
		if n == 0 || n > 18432 {
			return rispostaHello{}, errors.New("record TLS non valido")
		}
		dati := make([]byte, n)
		if _, err := io.ReadFull(c, dati); err != nil {
			return rispostaHello{}, err
		}
		switch tipo {
		case 21: // alert
			if len(hs) == 0 {
				r := rispostaHello{Esito: esitoRifiutato}
				if len(dati) >= 2 {
					r.Alert = dati[1]
				}
				return r, nil
			}
			return rispostaHello{}, errors.New("alert a meta' del ServerHello")
		case 22:
			hs = append(hs, dati...)
		default:
			if len(hs) == 0 && tipo >= 0x80 {
				// Risposta SSLv2 o non TLS.
				return rispostaHello{Esito: esitoRifiutato}, nil
			}
			return rispostaHello{}, fmt.Errorf("record TLS di tipo %d inatteso", tipo)
		}
		if len(hs) > maxHandshakeServer {
			return rispostaHello{}, errors.New("ServerHello troppo lungo")
		}
		if len(hs) >= 4 {
			lung := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if hs[0] != 2 {
				return rispostaHello{}, fmt.Errorf("messaggio di handshake %d invece del ServerHello", hs[0])
			}
			if len(hs) >= 4+lung {
				return interpretaServerHello(hs[4 : 4+lung])
			}
		}
	}
}

// interpretaServerHello legge versione, suite e supported_versions.
func interpretaServerHello(b []byte) (rispostaHello, error) {
	if len(b) < 38 {
		return rispostaHello{}, errors.New("ServerHello troppo corto")
	}
	r := rispostaHello{Esito: esitoAccettato, Versione: binary.BigEndian.Uint16(b[0:2])}
	r.HRR = bytes.Equal(b[2:34], helloRetryRandom)
	sid := int(b[34])
	p := 35 + sid
	if len(b) < p+3 {
		return rispostaHello{}, errors.New("ServerHello troppo corto")
	}
	r.Suite = binary.BigEndian.Uint16(b[p : p+2])
	p += 3
	if len(b) >= p+2 {
		fine := p + 2 + int(binary.BigEndian.Uint16(b[p:p+2]))
		p += 2
		for p+4 <= len(b) && p+4 <= fine {
			tipo := binary.BigEndian.Uint16(b[p : p+2])
			n := int(binary.BigEndian.Uint16(b[p+2 : p+4]))
			p += 4
			if p+n > len(b) {
				break
			}
			if tipo == 0x002b && n == 2 {
				r.Versione = binary.BigEndian.Uint16(b[p : p+2])
			}
			p += n
		}
	}
	return r, nil
}

// chiusura: EOF o reset, cioe' il server ha chiuso invece di rispondere.
func chiusura(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "connection reset") || strings.Contains(s, "broken pipe")
}

// inviaHello manda un ClientHello su una connessione gia' aperta (e gia'
// passata per lo STARTTLS) e ne legge la risposta.
func inviaHello(ctx context.Context, c net.Conn, hello []byte, timeout time.Duration) (rispostaHello, error) {
	scadenza := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(scadenza) {
		scadenza = d
	}
	_ = c.SetDeadline(scadenza)
	if _, err := c.Write(hello); err != nil {
		if chiusura(err) {
			return rispostaHello{Esito: esitoRifiutato}, nil
		}
		return rispostaHello{}, err
	}
	return leggiServerHello(c)
}
