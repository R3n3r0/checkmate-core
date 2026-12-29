package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"time"
)

// Interroga esegue i tre controlli.
func Interroga(ctx context.Context, o opzioni) (*Risultato, error) {
	ris := &Risultato{}
	conn, chiudi, err := socket(ctx, o)
	if err != nil {
		return nil, err
	}
	defer chiudi()

	// --- mode 3, query client ---
	var t1 time.Time
	var t1NTP uint64
	pkt3 := func() []byte {
		p := make([]byte, 48)
		p[0] = 0<<6 | 4<<3 | 3 // LI 0, VN 4, mode 3
		t1 = time.Now()
		t1NTP = aNTP(t1)
		binary.BigEndian.PutUint64(p[40:], t1NTP)
		return p
	}
	_, err = scambia(ctx, conn, o, o.Ritentativi+1, pkt3, func(b []byte) bool {
		t4 := time.Now()
		if len(b) < 48 || b[0]&7 != 4 || binary.BigEndian.Uint64(b[24:]) != t1NTP {
			return false
		}
		ris.Orologio = interpretaOrologio(b, t1, t4)
		return true
	})
	if errors.Is(err, errRifiutato) {
		ris.Rifiutato = true
		return ris, nil
	}

	// --- mode 6, READVAR ---
	if o.Mode6 {
		ris.Mode6 = &Controllo{}
		var seq uint16
		frammenti := map[int][]byte{}
		totale, fine, visti := 0, -1, 0
		pkt6 := func() []byte {
			seq = uint16(rand.IntN(65535)) + 1
			clear(frammenti)
			totale, fine, visti = 0, -1, 0
			p := make([]byte, 12)
			p[0] = 0<<6 | 2<<3 | 6 // VN 2, mode 6
			p[1] = 2               // READVAR
			binary.BigEndian.PutUint16(p[2:], seq)
			return p
		}
		_, err := scambia(ctx, conn, o, o.Ritentativi+1, pkt6, func(b []byte) bool {
			if len(b) < 12 || b[0]&7 != 6 || b[1]&0x80 == 0 || b[1]&0x1f != 2 || binary.BigEndian.Uint16(b[2:]) != seq {
				return false
			}
			ris.Mode6.Risposto = true
			if b[1]&0x40 != 0 {
				ris.Mode6.Errore = true
				return true
			}
			off, cnt := int(binary.BigEndian.Uint16(b[8:])), int(binary.BigEndian.Uint16(b[10:]))
			if 12+cnt > len(b) || off > maxDati6 {
				return false
			}
			visti++
			if _, gia := frammenti[off]; !gia && totale+cnt <= maxDati6 {
				frammenti[off] = append([]byte(nil), b[12:12+cnt]...)
				totale += cnt
			}
			if b[1]&0x20 == 0 {
				fine = off + cnt
			}
			// Completa quando l'ultimo frammento e' arrivato e i pezzi coprono
			// tutto, oppure quando si e' raggiunto il tetto.
			return (fine >= 0 && totale >= fine) || visti >= maxFrammenti6 || totale >= maxDati6
		})
		if errors.Is(err, errRifiutato) {
			ris.Rifiutato = true
			return ris, nil
		}
		if ris.Mode6.Risposto && !ris.Mode6.Errore {
			ris.Mode6.Variabili, ris.Mode6.Conteggio = variabili(riassembla(frammenti))
		}
	}

	// --- mode 7, MON_GETLIST: una sola richiesta ---
	if o.Mode7 {
		m, err := monlist(ctx, conn, o)
		if err != nil {
			ris.Rifiutato = true
			return ris, nil
		}
		ris.Mode7 = m
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%s: tempo massimo superato", o.Host)
	}
	return ris, nil
}

// monlist manda la richiesta MON_GETLIST_1 e legge le risposte per al massimo
// maxPacchetti7 pacchetti o maxByte7 byte.
func monlist(ctx context.Context, conn net.Conn, o opzioni) (*Monlist, error) {
	m := &Monlist{}
	p := make([]byte, lunghezzaMonlist)
	p[0] = 0<<7 | 0<<6 | 2<<3 | 7 // R 0, M 0, VN 2, mode 7
	p[1] = 0                      // A 0, sequenza 0
	p[2] = 3                      // IMPL_XNTPD
	p[3] = 42                     // REQ_MON_GETLIST_1
	if _, err := conn.Write(p); err != nil {
		return nil, errRifiutato
	}
	buf := make([]byte, maxPacchetto)
	conn.SetReadDeadline(time.Now().Add(o.Timeout))
	for letti := 0; letti < maxPacchetti7*4; letti++ {
		n, err := conn.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() || ctx.Err() != nil {
				break
			}
			if m.Risposto {
				break
			}
			return nil, errRifiutato
		}
		b := buf[:n]
		if n < 8 || b[0]&0x80 == 0 || b[0]&7 != 7 || b[3] != 42 {
			continue
		}
		m.Risposto = true
		m.Pacchetti++
		m.Byte += n
		cod := int(b[4] >> 4)
		if m.Pacchetti == 1 {
			m.CodiceErr = cod
		}
		if cod == 0 {
			m.Voci += int(b[4]&0x0f)<<8 | int(b[5])
		}
		// INFO_ERR_NODATA (4): la funzione e' attiva ma la lista e' vuota.
		m.Abilitata = m.Abilitata || cod == 0 || cod == 4
		if m.Pacchetti >= maxPacchetti7 || m.Byte >= maxByte7 {
			m.Troncata = b[0]&0x40 != 0
			break
		}
		if b[0]&0x40 == 0 { // bit M: altri pacchetti in arrivo
			break
		}
		conn.SetReadDeadline(time.Now().Add(silenzio7))
	}
	return m, nil
}
