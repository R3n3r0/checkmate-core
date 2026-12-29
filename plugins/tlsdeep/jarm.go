package main

// JARM: l'impronta attiva di un server TLS di Salesforce (BSD-3-Clause,
// https://github.com/salesforce/jarm). Dieci ClientHello con versioni,
// ordini di suite, ALPN ed estensioni diversi; di ogni ServerHello si tengono
// suite, versione, ALPN e l'elenco delle estensioni, e il tutto si riduce a
// 62 caratteri. Due server con lo stesso stack e la stessa configurazione
// hanno lo stesso JARM: serve a riconoscere un cambio di stack (change-watch)
// e i gruppi di host gemelli.
//
// Questa e' una riscrittura in Go dell'implementazione di riferimento in
// Python (jarm.py): stessi pacchetti, stesso parsing, stesso hash.

import (
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"strings"
)

// sondaJARM e' uno dei dieci pacchetti.
type sondaJARM struct {
	versione   string // TLS_1.1, TLS_1.2, TLS_1.3
	suite      string // ALL, NO1.3
	ordine     string // FORWARD, REVERSE, TOP_HALF, BOTTOM_HALF, MIDDLE_OUT
	grease     bool
	alpnRaro   bool
	supporto   string // 1.2_SUPPORT, 1.3_SUPPORT, NO_SUPPORT
	ordineExts string // FORWARD, REVERSE
}

var sondeJARM = []sondaJARM{
	{"TLS_1.2", "ALL", "FORWARD", false, false, "1.2_SUPPORT", "REVERSE"},
	{"TLS_1.2", "ALL", "REVERSE", false, false, "1.2_SUPPORT", "FORWARD"},
	{"TLS_1.2", "ALL", "TOP_HALF", false, false, "NO_SUPPORT", "FORWARD"},
	{"TLS_1.2", "ALL", "BOTTOM_HALF", false, true, "NO_SUPPORT", "FORWARD"},
	{"TLS_1.2", "ALL", "MIDDLE_OUT", true, true, "NO_SUPPORT", "REVERSE"},
	{"TLS_1.1", "ALL", "FORWARD", false, false, "NO_SUPPORT", "FORWARD"},
	{"TLS_1.3", "ALL", "FORWARD", false, false, "1.3_SUPPORT", "REVERSE"},
	{"TLS_1.3", "ALL", "REVERSE", false, false, "1.3_SUPPORT", "FORWARD"},
	{"TLS_1.3", "NO1.3", "FORWARD", false, false, "1.3_SUPPORT", "FORWARD"},
	{"TLS_1.3", "ALL", "MIDDLE_OUT", true, false, "1.3_SUPPORT", "REVERSE"},
}

func esa(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func blocchi(s string) [][]byte {
	var out [][]byte
	for _, x := range strings.Fields(s) {
		out = append(out, esa(x))
	}
	return out
}

var (
	suiteJARMTutte = blocchi("0016 0033 0067 c09e c0a2 009e 0039 006b c09f c0a3 009f 0045 00be 0088 00c4 009a c008 c009 c023 c0ac c0ae c02b c00a c024 c0ad c0af c02c c072 c073 cca9 1302 1301 cc14 c007 c012 c013 c027 c02f c014 c028 c030 c060 c061 c076 c077 cca8 1305 1304 1303 cc13 c011 000a 002f 003c c09c c0a0 009c 0035 003d c09d c0a1 009d 0041 00ba 0084 00c0 0007 0004 0005")
	suiteJARMNo13  = blocchi("0016 0033 0067 c09e c0a2 009e 0039 006b c09f c0a3 009f 0045 00be 0088 00c4 009a c008 c009 c023 c0ac c0ae c02b c00a c024 c0ad c0af c02c c072 c073 cca9 cc14 c007 c012 c013 c027 c02f c014 c028 c030 c060 c061 c076 c077 cca8 cc13 c011 000a 002f 003c c09c c0a0 009c 0035 003d c09d c0a1 009d 0041 00ba 0084 00c0 0007 0004 0005")
	// suiteJARMHash e' l'elenco con cui la suite scelta diventa due cifre.
	suiteJARMHash = blocchi("0004 0005 0007 000a 0016 002f 0033 0035 0039 003c 003d 0041 0045 0067 006b 0084 0088 009a 009c 009d 009e 009f 00ba 00be 00c0 00c4 c007 c008 c009 c00a c011 c012 c013 c014 c023 c024 c027 c028 c02b c02c c02f c030 c060 c061 c072 c073 c076 c077 c09c c09d c09e c09f c0a0 c0a1 c0a2 c0a3 c0ac c0ad c0ae c0af cc13 cc14 cca8 cca9 1301 1302 1303 1304 1305")
	greaseJARM    = blocchi("0a0a 1a1a 2a2a 3a3a 4a4a 5a5a 6a6a 7a7a 8a8a 9a9a aaaa baba caca dada eaea fafa")
	alpnTutti     = blocchi("08687474702f302e39 08687474702f312e30 08687474702f312e31 06737064792f31 06737064792f32 06737064792f33 026832 03683263 026871")
	alpnRari      = blocchi("08687474702f302e39 08687474702f312e30 06737064792f31 06737064792f32 06737064792f33 03683263 026871")
)

// mescola e' cipher_mung di jarm.py.
func mescola(l [][]byte, richiesta string) [][]byte {
	n := len(l)
	var out [][]byte
	switch richiesta {
	case "REVERSE":
		for i := n - 1; i >= 0; i-- {
			out = append(out, l[i])
		}
	case "BOTTOM_HALF":
		if n%2 == 1 {
			out = append(out, l[n/2+1:]...)
		} else {
			out = append(out, l[n/2:]...)
		}
	case "TOP_HALF":
		if n%2 == 1 {
			out = append(out, l[n/2])
		}
		out = append(out, mescola(mescola(l, "REVERSE"), "BOTTOM_HALF")...)
	case "MIDDLE_OUT":
		m := n / 2
		if n%2 == 1 {
			out = append(out, l[m])
			for i := 1; i <= m; i++ {
				out = append(out, l[m+i], l[m-i])
			}
		} else {
			for i := 1; i <= m; i++ {
				out = append(out, l[m-1+i], l[m-i])
			}
		}
	default:
		out = append(out, l...)
	}
	return out
}

func casualeDi(l [][]byte) []byte {
	i, err := rand.Int(rand.Reader, big.NewInt(int64(len(l))))
	if err != nil {
		return l[0]
	}
	return l[i.Int64()]
}
