package secretmask

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Normalizza toglie dal valore cio' che non fa parte del segreto (spazi,
// virgolette, a capo finali), cosi' che lo stesso segreto letto da un bundle
// JS, da un file .env o da un report abbia la stessa impronta.
func Normalizza(segreto string) string {
	s := strings.TrimSpace(segreto)
	for len(s) >= 2 {
		a, z := s[0], s[len(s)-1]
		if (a == '"' || a == '\'' || a == '`') && a == z {
			s = strings.TrimSpace(s[1 : len(s)-1])
			continue
		}
		break
	}
	return s
}

// Impronta ritorna le prime 12 cifre esadecimali di
// SHA-256("checkmate/secretmask/v1\x00" + segreto normalizzato). Con 48 bit
// due segreti diversi collidono con probabilita' trascurabile entro le
// decine di migliaia di finding di un'installazione.
func Impronta(segreto string) string {
	h := sha256.Sum256([]byte(dominio + Normalizza(segreto)))
	return hex.EncodeToString(h[:])[:LunghezzaImpronta]
}
