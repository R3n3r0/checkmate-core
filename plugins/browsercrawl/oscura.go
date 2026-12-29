package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

// oscura toglie la URL del proxy e il token da un errore: non devono finire
// nello storico dei run.
func oscura(err error, segreti ...string) error {
	return fmt.Errorf("%s", oscuraTesto(err.Error(), segreti...))
}

func oscuraTesto(s string, segreti ...string) string {
	for _, x := range segreti {
		if len(x) >= 4 {
			s = strings.ReplaceAll(s, x, "***")
		}
	}
	return s
}

// pulisci toglie la URL dagli errori e accorcia i blocchi di netguard.
func pulisci(err error) string {
	err = netguard.SenzaURL(err)
	s := err.Error()
	if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
		return s[i:]
	}
	return tronca(s, 300)
}

func tronca(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// sommaURL dà una chiave corta e non reversibile di una URL, per i log di
// diagnostica su stderr senza scriverci la URL intera.
func sommaURL(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:6])
}
