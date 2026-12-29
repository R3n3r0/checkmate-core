package main

import (
	"encoding/base64"
	"encoding/binary"
	"math/bits"
	"strings"
)

// HashFavicon calcola l'hash della favicon come lo usano Shodan e gli altri
// motori di ricerca (http.favicon.hash): MurmurHash3 x86 a 32 bit, seme 0,
// sulla codifica base64 del file spezzata in righe da 76 caratteri, ognuna
// chiusa da "\n" (la forma di base64.encodebytes di Python), letto come
// intero con segno.
func HashFavicon(dati []byte) int32 {
	b64 := base64.StdEncoding.EncodeToString(dati)
	var sb strings.Builder
	sb.Grow(len(b64) + len(b64)/76 + 1)
	for len(b64) > 76 {
		sb.WriteString(b64[:76])
		sb.WriteByte('\n')
		b64 = b64[76:]
	}
	sb.WriteString(b64)
	sb.WriteByte('\n')
	return int32(Murmur3([]byte(sb.String()), 0))
}

// Murmur3 e' MurmurHash3_x86_32 (dominio pubblico, Austin Appleby).
func Murmur3(dati []byte, seme uint32) uint32 {
	const (
		c1 = 0xcc9e2d51
		c2 = 0x1b873593
	)
	h := seme
	n := len(dati)
	blocchi := n / 4
	for i := 0; i < blocchi; i++ {
		k := binary.LittleEndian.Uint32(dati[i*4:])
		k *= c1
		k = bits.RotateLeft32(k, 15)
		k *= c2
		h ^= k
		h = bits.RotateLeft32(h, 13)
		h = h*5 + 0xe6546b64
	}
	coda := dati[blocchi*4:]
	var k uint32
	switch len(coda) {
	case 3:
		k ^= uint32(coda[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(coda[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(coda[0])
		k *= c1
		k = bits.RotateLeft32(k, 15)
		k *= c2
		h ^= k
	}
	h ^= uint32(n)
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}
