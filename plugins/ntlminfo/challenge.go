package ntlminfo

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

// ---------------------------------------------------------------------------
// CHALLENGE

// Cerca trova il primo CHALLENGE NTLMSSP in b (un blob SPNEGO, un TSRequest,
// il messaggio nudo) e lo interpreta. Non serve decodificare l'ASN.1 che lo
// avvolge: la firma lo individua, e il messaggio e' autodescritto.
func Cerca(b []byte) (*Info, error) {
	for off := 0; off < len(b); {
		i := bytes.Index(b[off:], Firma)
		if i < 0 {
			break
		}
		msg := b[off+i:]
		if len(msg) >= 12 && binary.LittleEndian.Uint32(msg[8:12]) == 2 {
			return Interpreta(msg)
		}
		off += i + len(Firma)
	}
	return nil, ErrAssente
}

// Interpreta legge un CHALLENGE che inizia all'inizio di msg. I byte dopo
// il messaggio sono ignorati.
func Interpreta(msg []byte) (*Info, error) {
	if len(msg) > maxMessaggio {
		msg = msg[:maxMessaggio]
	}
	if len(msg) < 48 || !bytes.Equal(msg[:8], Firma) || binary.LittleEndian.Uint32(msg[8:12]) != 2 {
		return nil, ErrAssente
	}
	info := &Info{Flags: binary.LittleEndian.Uint32(msg[20:24])}
	if nome, ok := leggiCampo(msg, 12); ok {
		info.TargetName = testo(nome, info.Flags&FlagUnicode != 0)
	}
	// Il campo VERSION c'e' se il flag e' acceso e l'intestazione e' lunga
	// abbastanza (offset del payload oltre i 56 byte).
	if info.Flags&FlagVersione != 0 && len(msg) >= 56 && inizioPayload(msg) >= 56 {
		v := Versione{Major: msg[48], Minor: msg[49], Build: binary.LittleEndian.Uint16(msg[50:52]), Revisione: msg[55]}
		if v.Major != 0 {
			info.Versione = &v
		}
	}
	if ti, ok := leggiCampo(msg, 40); ok {
		if err := info.avPair(ti); err != nil {
			return nil, err
		}
	}
	return info, nil
}

// inizioPayload e' l'offset piu' basso fra i campi a lunghezza variabile:
// dove finisce l'intestazione.
func inizioPayload(msg []byte) int {
	min := len(msg)
	for _, pos := range []int{12, 40} {
		n := binary.LittleEndian.Uint16(msg[pos : pos+2])
		off := int(binary.LittleEndian.Uint32(msg[pos+4 : pos+8]))
		if n > 0 && off < min {
			min = off
		}
	}
	return min
}

// leggiCampo ritorna i byte di un descrittore Len/MaxLen/Offset in pos.
func leggiCampo(msg []byte, pos int) ([]byte, bool) {
	if len(msg) < pos+8 {
		return nil, false
	}
	n := int(binary.LittleEndian.Uint16(msg[pos : pos+2]))
	off := int(binary.LittleEndian.Uint32(msg[pos+4 : pos+8]))
	if n == 0 || off < 0 || off > len(msg) || n > len(msg)-off {
		return nil, false
	}
	return msg[off : off+n], true
}

func (info *Info) avPair(b []byte) error {
	for i := 0; i < maxAV && len(b) >= 4; i++ {
		id := binary.LittleEndian.Uint16(b[0:2])
		n := int(binary.LittleEndian.Uint16(b[2:4]))
		b = b[4:]
		if id == avFine {
			return nil
		}
		if n > len(b) {
			return fmt.Errorf("AV pair %d troncata", id)
		}
		v := b[:n]
		b = b[n:]
		switch id {
		case avNomeNetBIOS:
			info.NomeNetBIOS = testo(v, true)
		case avDominioNetBIOS:
			info.DominioNetBIOS = testo(v, true)
		case avNomeDNS:
			info.NomeDNS = strings.ToLower(testo(v, true))
		case avDominioDNS:
			info.DominioDNS = strings.ToLower(testo(v, true))
		case avAlberoDNS:
			info.AlberoDNS = strings.ToLower(testo(v, true))
		case avTimestamp:
			if n == 8 {
				info.Ora = DaFiletime(binary.LittleEndian.Uint64(v))
			}
		}
	}
	return nil
}

// testo decodifica UTF-16LE (o OEM) e toglie i caratteri di controllo: i
// nomi finiscono in UI, finding e ticket.
func testo(b []byte, unicode bool) string {
	var s string
	if unicode {
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[2*i:])
		}
		s = string(utf16.Decode(u))
	} else {
		s = string(b)
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxCampo {
		s = string(r[:maxCampo])
	}
	return s
}

// UTF16 codifica s in UTF-16LE, per i percorsi SMB2.
func UTF16(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

// Testo16 decodifica UTF-16LE ripulendo i caratteri di controllo.
func Testo16(b []byte) string { return testo(b, true) }

// DaFiletime converte un FILETIME (centinaia di nanosecondi dal 1601).
func DaFiletime(ft uint64) time.Time {
	if ft == 0 {
		return time.Time{}
	}
	const dal1601 = 116444736000000000
	if ft < dal1601 {
		return time.Time{}
	}
	return time.Unix(0, int64(ft-dal1601)*100).UTC()
}

// Casuale ritorna n byte casuali (GUID del client, salt).
func Casuale(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
