package main

// Costruzione dei dieci pacchetti ClientHello di JARM (packet_building di
// jarm.py) e delle loro estensioni.

import (
	"bytes"
	"crypto/rand"
)

func p16(v int) []byte { return []byte{byte(v >> 8), byte(v)} }

// pacchettoJARM e' packet_building di jarm.py.
func pacchettoJARM(s sondaJARM, host string) []byte {
	var rec, ch bytes.Buffer
	rec.WriteByte(0x16)
	switch s.versione {
	case "TLS_1.3":
		rec.Write([]byte{3, 1})
		ch.Write([]byte{3, 3})
	case "TLS_1.1":
		rec.Write([]byte{3, 2})
		ch.Write([]byte{3, 2})
	default:
		rec.Write([]byte{3, 3})
		ch.Write([]byte{3, 3})
	}
	r := make([]byte, 64)
	_, _ = rand.Read(r)
	ch.Write(r[:32])
	ch.WriteByte(32)
	ch.Write(r[32:])

	lista := suiteJARMTutte
	if s.suite == "NO1.3" {
		lista = suiteJARMNo13
	}
	if s.ordine != "FORWARD" {
		lista = mescola(lista, s.ordine)
	}
	if s.grease {
		lista = append([][]byte{casualeDi(greaseJARM)}, lista...)
	}
	suite := bytes.Join(lista, nil)
	ch.Write(p16(len(suite)))
	ch.Write(suite)
	ch.Write([]byte{1, 0})
	ch.Write(estensioniJARM(s, host))

	hs := append([]byte{1, 0}, p16(ch.Len())...)
	hs = append(hs, ch.Bytes()...)
	rec.Write(p16(len(hs)))
	rec.Write(hs)
	return rec.Bytes()
}

// estensioniJARM e' get_extensions di jarm.py.
func estensioniJARM(s sondaJARM, host string) []byte {
	var e bytes.Buffer
	if s.grease {
		e.Write(casualeDi(greaseJARM))
		e.Write([]byte{0, 0})
	}
	// server_name
	e.Write([]byte{0, 0})
	e.Write(p16(len(host) + 5))
	e.Write(p16(len(host) + 3))
	e.WriteByte(0)
	e.Write(p16(len(host)))
	e.WriteString(host)

	e.Write(esa("00170000"))                                         // extended_master_secret
	e.Write(esa("0001000101"))                                       // max_fragment_length
	e.Write(esa("ff01000100"))                                       // renegotiation_info
	e.Write(esa("000a000a0008001d001700180019"))                     // supported_groups
	e.Write(esa("000b00020100"))                                     // ec_point_formats
	e.Write(esa("00230000"))                                         // session_ticket
	e.Write(alpnJARM(s))                                             // ALPN
	e.Write(esa("000d00140012040308040401050308050501080606010201")) // signature_algorithms
	e.Write(keyShareJARM(s.grease))
	e.Write(esa("002d00020101")) // psk_key_exchange_modes
	if s.versione == "TLS_1.3" || s.supporto == "1.2_SUPPORT" {
		e.Write(versioniJARM(s))
	}
	return append(p16(e.Len()), e.Bytes()...)
}

func alpnJARM(s sondaJARM) []byte {
	l := alpnTutti
	if s.alpnRaro {
		l = alpnRari
	}
	if s.ordineExts != "FORWARD" {
		l = mescola(l, s.ordineExts)
	}
	tutti := bytes.Join(l, nil)
	out := []byte{0x00, 0x10}
	out = append(out, p16(len(tutti)+2)...)
	out = append(out, p16(len(tutti))...)
	return append(out, tutti...)
}

func keyShareJARM(grease bool) []byte {
	var sh bytes.Buffer
	if grease {
		sh.Write(casualeDi(greaseJARM))
		sh.Write([]byte{0, 1, 0})
	}
	sh.Write([]byte{0, 0x1d, 0, 0x20})
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	sh.Write(k)
	out := []byte{0x00, 0x33}
	out = append(out, p16(sh.Len()+2)...)
	out = append(out, p16(sh.Len())...)
	return append(out, sh.Bytes()...)
}

func versioniJARM(s sondaJARM) []byte {
	v := blocchi("0301 0302 0303")
	if s.supporto != "1.2_SUPPORT" {
		v = blocchi("0301 0302 0303 0304")
	}
	if s.ordineExts != "FORWARD" {
		v = mescola(v, s.ordineExts)
	}
	var b bytes.Buffer
	if s.grease {
		b.Write(casualeDi(greaseJARM))
	}
	b.Write(bytes.Join(v, nil))
	out := []byte{0x00, 0x2b}
	out = append(out, p16(b.Len()+1)...)
	out = append(out, byte(b.Len()))
	return append(out, b.Bytes()...)
}
