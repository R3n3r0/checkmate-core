package main

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"
)

// serverFinto e' un server NTP su UDP. Per ogni modo si sceglie se rispondere
// e come. Conta le richieste ricevute per modo.
type serverFinto struct {
	client   bool          // risponde alla query client
	scarto   time.Duration // di quanto l'orologio del server e' avanti
	stratum  byte
	refid    [4]byte
	readvar  string // dati della READVAR; vuoti = nessuna risposta
	errore6  bool   // risponde alla READVAR con il bit E
	frammAt  int    // spezza la READVAR in frammenti da tanti byte (0 = uno solo)
	monlist  int    // pacchetti di risposta a monlist; 0 = nessuna risposta
	errore7  int    // codice d'errore nella risposta a monlist
	estraneo bool   // prima di ogni risposta manda un datagramma estraneo

	mu        sync.Mutex
	richieste map[byte]int
}

func (s *serverFinto) conta(m byte) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.richieste[m]
}

func avvia(t *testing.T, s *serverFinto) int {
	t.Helper()
	s.richieste = map[byte]int{}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, da, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 1 {
				continue
			}
			b := append([]byte(nil), buf[:n]...)
			modo := b[0] & 7
			s.mu.Lock()
			s.richieste[modo]++
			s.mu.Unlock()
			if s.estraneo {
				pc.WriteTo([]byte{0xde, 0xad}, da)
			}
			switch modo {
			case 3:
				if !s.client || n < 48 {
					continue
				}
				r := make([]byte, 48)
				r[0] = 4<<3 | 4
				r[1] = s.stratum
				r[2], r[3] = 6, 0xe9
				binary.BigEndian.PutUint32(r[4:], 0x00008000) // root delay 0.5 s
				copy(r[12:], s.refid[:])
				ora := time.Now().Add(s.scarto)
				copy(r[24:32], b[40:48]) // origin = transmit del client
				binary.BigEndian.PutUint64(r[32:], aNTP(ora))
				binary.BigEndian.PutUint64(r[40:], aNTP(ora))
				pc.WriteTo(r, da)
			case 6:
				if n < 12 || (s.readvar == "" && !s.errore6) {
					continue
				}
				if s.errore6 {
					r := append([]byte(nil), b[:12]...)
					r[1] |= 0x80 | 0x40
					pc.WriteTo(r, da)
					continue
				}
				dati := []byte(s.readvar)
				passo := s.frammAt
				if passo == 0 {
					passo = len(dati)
				}
				// I frammenti partono in ordine inverso: il plugin deve
				// riassemblarli per offset.
				var pezzi [][]byte
				for off := 0; off < len(dati); off += passo {
					fine := min(off+passo, len(dati))
					r := make([]byte, 12, 12+fine-off)
					copy(r, b[:4])
					r[1] = 0x80 | 2
					if fine < len(dati) {
						r[1] |= 0x20
					}
					binary.BigEndian.PutUint16(r[8:], uint16(off))
					binary.BigEndian.PutUint16(r[10:], uint16(fine-off))
					pezzi = append(pezzi, append(r, dati[off:fine]...))
				}
				for i := len(pezzi) - 1; i >= 0; i-- {
					pc.WriteTo(pezzi[i], da)
				}
			case 7:
				if s.monlist == 0 || n < 8 || b[3] != 42 {
					continue
				}
				for i := 0; i < s.monlist; i++ {
					r := make([]byte, 8+6*72)
					r[0] = 0x80 | 2<<3 | 7
					if i < s.monlist-1 {
						r[0] |= 0x40
					}
					r[2], r[3] = 3, 42
					r[4] = byte(s.errore7 << 4)
					if s.errore7 == 0 {
						r[5], r[7] = 6, 72
					} else {
						r = r[:8]
					}
					pc.WriteTo(r, da)
				}
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}
