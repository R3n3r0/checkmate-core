package main

import (
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

func aNTP(t time.Time) uint64 {
	sec := uint64(t.Unix() + epocaNTP)
	frac := uint64(t.Nanosecond()) << 32 / 1e9
	return sec<<32 | frac
}

func daNTP(v uint64) time.Time {
	sec := int64(v>>32) - epocaNTP
	nsec := int64((v & 0xffffffff) * 1e9 >> 32)
	return time.Unix(sec, nsec)
}

func corto(v uint32) float64 { return float64(v>>16) + float64(v&0xffff)/65536 }

func interpretaOrologio(b []byte, t1, t4 time.Time) *Orologio {
	o := &Orologio{
		Leap: int(b[0] >> 6), Versione: int(b[0] >> 3 & 7), Stratum: int(b[1]), Precisione: int(int8(b[3])),
		RootDelay:      corto(binary.BigEndian.Uint32(b[4:])),
		RootDispersion: corto(binary.BigEndian.Uint32(b[8:])),
	}
	ref := b[12:16]
	switch {
	case o.Stratum == 0:
		o.Kiss = ascii(ref)
	case o.Stratum == 1:
		o.RefID = ascii(ref)
	default:
		o.RefID = fmt.Sprintf("%d.%d.%d.%d", ref[0], ref[1], ref[2], ref[3])
	}
	t2 := daNTP(binary.BigEndian.Uint64(b[32:]))
	t3 := daNTP(binary.BigEndian.Uint64(b[40:]))
	o.Offset = (t2.Sub(t1) + t3.Sub(t4)) / 2
	o.Ritardo = t4.Sub(t1) - t3.Sub(t2)
	return o
}

func ascii(b []byte) string {
	return strings.TrimRight(pulisci(string(b)), " ")
}

// riassembla mette in ordine i frammenti della risposta di controllo.
func riassembla(f map[int][]byte) []byte {
	off := make([]int, 0, len(f))
	for k := range f {
		off = append(off, k)
	}
	sort.Ints(off)
	var out []byte
	for _, k := range off {
		if k < len(out) {
			continue // sovrapposto: si tiene il primo
		}
		out = append(out, f[k]...)
	}
	return out
}

// variabili legge `nome=valore, nome="valore con, virgole", ...` e tiene le
// variabili che identificano il server.
func variabili(dati []byte) (map[string]string, int) {
	interessanti := map[string]bool{"version": true, "system": true, "processor": true, "stratum": true, "refid": true, "leap": true, "peer": true}
	out := map[string]string{}
	s := pulisci(strings.ReplaceAll(string(dati), "\r\n", " "))
	conteggio := 0
	for len(s) > 0 && conteggio < maxVariabili {
		s = strings.TrimLeft(s, " ,")
		if s == "" {
			break
		}
		var nome, resto, valore string
		uguale, virgola := strings.IndexByte(s, '='), strings.IndexByte(s, ',')
		switch {
		case uguale < 0 && virgola < 0:
			nome = s // ultima variabile, senza valore
		case uguale < 0 || (virgola >= 0 && virgola < uguale):
			nome, resto = s[:virgola], s[virgola:] // variabile senza valore
		default:
			nome, resto = s[:uguale], s[uguale+1:]
			if strings.HasPrefix(resto, `"`) {
				// Valore fra virgolette: puo' contenere virgole.
				if j := strings.IndexByte(resto[1:], '"'); j < 0 {
					valore, resto = resto[1:], ""
				} else {
					valore, resto = resto[1:1+j], resto[2+j:]
				}
			} else if i := strings.IndexByte(resto, ','); i >= 0 {
				valore, resto = resto[:i], resto[i:]
			} else {
				valore, resto = resto, ""
			}
		}
		nome = strings.TrimSpace(nome)
		if nome != "" {
			conteggio++
			if interessanti[nome] {
				out[nome] = tronca(strings.TrimSpace(valore), 200)
			}
		}
		s = resto
	}
	return out, conteggio
}

func pulisci(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

func ms(d time.Duration) float64 { return math.Round(float64(d)/float64(time.Microsecond)) / 1000 }
