package main

// ClientHello costruiti a mano. crypto/tls di Go offre solo le suite che
// implementa e non permette di chiedere SSLv3, le suite EXPORT, NULL, anon,
// RC4 o DES: per sapere cosa accetta un server bisogna offrirle, e per
// offrirle basta scrivere il ClientHello. Il plugin non completa mai
// l'handshake: legge il ServerHello (o l'alert) e chiude. Nessuna chiave
// viene negoziata, nessun dato applicativo viene inviato.

import (
	"bytes"
	"crypto/rand"
)

// helloRetryRandom e' il random che identifica una HelloRetryRequest (RFC
// 8446, 4.1.3).
var helloRetryRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// costruisciHello scrive il record con il ClientHello di una versione che
// offre le suite date, nell'ordine dato. Le estensioni sono quelle che
// servono perche' il server possa scegliere qualunque suite: SNI, gruppi
// ellittici, formati dei punti, algoritmi di firma, renegotiation_info e,
// per TLS 1.3, supported_versions e una key_share x25519 casuale.
func costruisciHello(versione uint16, suite []uint16, sni string) []byte {
	var corpo bytes.Buffer
	legacy := versione
	if versione == verTLS13 {
		legacy = verTLS12
	}
	scrivi16(&corpo, legacy)
	casuale := make([]byte, 32)
	_, _ = rand.Read(casuale)
	corpo.Write(casuale)
	if versione == verTLS13 {
		// Una session id da 32 byte, come i client reali in "compatibility
		// mode": alcuni middlebox rifiutano quelle vuote.
		sid := make([]byte, 32)
		_, _ = rand.Read(sid)
		corpo.WriteByte(32)
		corpo.Write(sid)
	} else {
		corpo.WriteByte(0)
	}
	scrivi16(&corpo, uint16(2*len(suite)))
	for _, s := range suite {
		scrivi16(&corpo, s)
	}
	corpo.Write([]byte{1, 0}) // compressione: solo null

	if versione != verSSL3 {
		var ext bytes.Buffer
		if sni != "" {
			nome := []byte(sni)
			scriviExt(&ext, 0x0000, func(b *bytes.Buffer) {
				scrivi16(b, uint16(len(nome)+3))
				b.WriteByte(0)
				scrivi16(b, uint16(len(nome)))
				b.Write(nome)
			})
		}
		// supported_groups: x25519, P-256, P-384, P-521, ffdhe2048, ffdhe3072.
		scriviExt(&ext, 0x000a, func(b *bytes.Buffer) {
			g := []uint16{0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101}
			scrivi16(b, uint16(2*len(g)))
			for _, x := range g {
				scrivi16(b, x)
			}
		})
		scriviExt(&ext, 0x000b, func(b *bytes.Buffer) { b.Write([]byte{1, 0}) })
		if versione >= verTLS12 {
			scriviExt(&ext, 0x000d, func(b *bytes.Buffer) {
				a := []uint16{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501, 0x0601, 0x0201, 0x0203, 0x0202}
				scrivi16(b, uint16(2*len(a)))
				for _, x := range a {
					scrivi16(b, x)
				}
			})
		}
		scriviExt(&ext, 0xff01, func(b *bytes.Buffer) { b.WriteByte(0) })
		if versione == verTLS13 {
			scriviExt(&ext, 0x002b, func(b *bytes.Buffer) { b.WriteByte(2); scrivi16(b, verTLS13) })
			scriviExt(&ext, 0x002d, func(b *bytes.Buffer) { b.Write([]byte{1, 1}) })
			chiave := make([]byte, 32)
			_, _ = rand.Read(chiave)
			scriviExt(&ext, 0x0033, func(b *bytes.Buffer) {
				scrivi16(b, 36)
				scrivi16(b, 0x001d)
				scrivi16(b, 32)
				b.Write(chiave)
			})
		}
		// Alcuni bilanciatori si bloccano su ClientHello fra 256 e 511 byte:
		// l'estensione padding (RFC 7685) li porta a 512.
		if n := corpo.Len() + 2 + ext.Len() + 4; n >= 256 && n < 512 {
			pad := 512 - n - 4
			if pad < 1 {
				pad = 1
			}
			scriviExt(&ext, 0x0015, func(b *bytes.Buffer) { b.Write(make([]byte, pad)) })
		}
		scrivi16(&corpo, uint16(ext.Len()))
		corpo.Write(ext.Bytes())
	}

	var hs bytes.Buffer
	hs.WriteByte(1) // client_hello
	hs.Write([]byte{byte(corpo.Len() >> 16), byte(corpo.Len() >> 8), byte(corpo.Len())})
	hs.Write(corpo.Bytes())

	var rec bytes.Buffer
	rec.WriteByte(22)
	if versione == verSSL3 {
		scrivi16(&rec, verSSL3)
	} else {
		scrivi16(&rec, verTLS10)
	}
	scrivi16(&rec, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func scrivi16(b *bytes.Buffer, v uint16) { b.Write([]byte{byte(v >> 8), byte(v)}) }

func scriviExt(b *bytes.Buffer, tipo uint16, f func(*bytes.Buffer)) {
	var dentro bytes.Buffer
	f(&dentro)
	scrivi16(b, tipo)
	scrivi16(b, uint16(dentro.Len()))
	b.Write(dentro.Bytes())
}
