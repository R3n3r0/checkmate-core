package main

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestValutaSuite(t *testing.T) {
	casi := map[string]string{
		"TLS_RSA_WITH_NULL_SHA":                         "null",
		"TLS_DH_anon_WITH_AES_128_CBC_SHA":              "anon",
		"TLS_RSA_EXPORT_WITH_RC4_40_MD5":                "export",
		"TLS_ECDHE_RSA_WITH_RC4_128_SHA":                "rc4",
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA":                 "3des",
		"TLS_DHE_RSA_WITH_DES_CBC_SHA":                  "des",
		"TLS_RSA_WITH_IDEA_CBC_SHA":                     "legacy-cipher",
		"TLS_RSA_WITH_AES_128_GCM_SHA256":               "no-forward-secrecy",
		"TLS_ECDH_RSA_WITH_AES_128_CBC_SHA":             "no-forward-secrecy",
		"TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8":            "short-tag",
		"TLS_AES_128_CCM_8_SHA256":                      "short-tag",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256":         "",
		"TLS_AES_256_GCM_SHA384":                        "",
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": "",
	}
	for nome, atteso := range casi {
		if d := ValutaSuite(nome); d.Motivo != atteso {
			t.Errorf("%s: %q, atteso %q", nome, d.Motivo, atteso)
		}
	}
	// Il catalogo non ha doppioni e ogni nome e' unico.
	visti := map[uint16]bool{}
	for _, s := range append(append([]Suite{}, catalogo...), suite13...) {
		if visti[s.ID] {
			t.Errorf("suite 0x%04X ripetuta", s.ID)
		}
		visti[s.ID] = true
	}
}

func TestMescolaJARM(t *testing.T) {
	l := blocchi("01 02 03 04 05")
	str := func(x [][]byte) string {
		var s []string
		for _, b := range x {
			s = append(s, hex.EncodeToString(b))
		}
		return strings.Join(s, ",")
	}
	casi := map[string]string{
		"FORWARD": "01,02,03,04,05", "REVERSE": "05,04,03,02,01", "BOTTOM_HALF": "04,05",
		"TOP_HALF": "03,02,01", "MIDDLE_OUT": "03,04,02,05,01",
	}
	for r, atteso := range casi {
		if got := str(mescola(l, r)); got != atteso {
			t.Errorf("%s: %s, atteso %s", r, got, atteso)
		}
	}
	if got := str(mescola(blocchi("01 02 03 04"), "MIDDLE_OUT")); got != "03,02,04,01" {
		t.Errorf("MIDDLE_OUT pari: %s", got)
	}
	if got := str(mescola(blocchi("01 02 03 04"), "BOTTOM_HALF")); got != "03,04" {
		t.Errorf("BOTTOM_HALF pari: %s", got)
	}
}

func TestHashJARM(t *testing.T) {
	vuoto := make([]string, 10)
	for i := range vuoto {
		vuoto[i] = "|||"
	}
	if h := HashJARM(vuoto); h != strings.Repeat("0", 62) {
		t.Errorf("hash vuoto: %s", h)
	}
	g := append([]string{"c02f|0303|h2|ff01-0010"}, vuoto[1:]...)
	somma := sha256.Sum256([]byte("h2ff01-0010"))
	atteso := "29d" + strings.Repeat("000", 9) + hex.EncodeToString(somma[:])[:32]
	if h := HashJARM(g); h != atteso || len(h) != 62 {
		t.Errorf("hash: %s, atteso %s", h, atteso)
	}
	// Una suite fuori elenco vale 70 (0x46), come in jarm.py.
	if byteSuite("ffff") != "46" || byteSuite("") != "00" || byteVersione("0304") != "e" {
		t.Error("cifre di suite o versione")
	}
}

func TestPacchettiJARMBenFormati(t *testing.T) {
	for _, s := range sondeJARM {
		p := pacchettoJARM(s, "www.example.com")
		if p[0] != 0x16 || int(p[3])<<8|int(p[4]) != len(p)-5 || p[5] != 1 {
			t.Fatalf("%+v: record non valido", s)
		}
		hs := int(p[6])<<16 | int(p[7])<<8 | int(p[8])
		if hs != len(p)-9 {
			t.Fatalf("%+v: lunghezza dell'handshake %d su %d", s, hs, len(p)-9)
		}
	}
}

func TestLetturaJARM(t *testing.T) {
	// ServerHello TLS 1.2: suite c02f, estensioni ff01 (vuota) e ALPN h2.
	var sh []byte
	sh = append(sh, 0x03, 0x03)
	sh = append(sh, make([]byte, 32)...)
	sh = append(sh, 0)          // session id vuota
	sh = append(sh, 0xc0, 0x2f) // suite
	sh = append(sh, 0)          // compressione
	ext := []byte{0xff, 0x01, 0, 1, 0, 0x00, 0x10, 0, 5, 0, 3, 2, 'h', '2'}
	sh = append(sh, byte(len(ext)>>8), byte(len(ext)))
	sh = append(sh, ext...)
	hs := append([]byte{2, 0, byte(len(sh) >> 8), byte(len(sh))}, sh...)
	rec := append([]byte{22, 3, 3, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	if got := letturaJARM(rec); got != "c02f|0303|h2|ff01-0010" {
		t.Errorf("lettura: %q", got)
	}
	if letturaJARM([]byte{21, 3, 3, 0, 2, 2, 40}) != "|||" || letturaJARM(nil) != "|||" {
		t.Error("alert o vuoto")
	}
}
