package main

// Riduzione delle dieci risposte JARM ai 62 caratteri dell'impronta
// (jarm_hash di jarm.py) e orchestrazione dei dieci invii.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// HashJARM e' jarm_hash: 62 caratteri.
func HashJARM(grezzo []string) string {
	vuoto := true
	for _, g := range grezzo {
		if g != "|||" {
			vuoto = false
		}
	}
	if vuoto {
		return strings.Repeat("0", 62)
	}
	var fuzzy, resto strings.Builder
	for _, g := range grezzo {
		p := strings.SplitN(g, "|", 4)
		for len(p) < 4 {
			p = append(p, "")
		}
		fuzzy.WriteString(byteSuite(p[0]))
		fuzzy.WriteString(byteVersione(p[1]))
		resto.WriteString(p[2])
		resto.WriteString(p[3])
	}
	h := sha256.Sum256([]byte(resto.String()))
	return fuzzy.String() + hex.EncodeToString(h[:])[:32]
}

func byteSuite(s string) string {
	if s == "" {
		return "00"
	}
	n := 1
	for _, b := range suiteJARMHash {
		if hex.EncodeToString(b) == s {
			break
		}
		n++
	}
	return fmt.Sprintf("%02x", n)
}

func byteVersione(v string) string {
	if len(v) < 4 {
		return "0"
	}
	i := int(v[3] - '0')
	if i < 0 || i > 5 {
		return "0"
	}
	return string("abcdef"[i])
}

// apriFunc apre una connessione al servizio, gia' pronta per il ClientHello.
type apriFunc func() (net.Conn, error)

// CalcolaJARM manda i dieci pacchetti. grezzo e' la forma "suite|versione|
// alpn|estensioni" di ciascuno. Un errore di connessione su un pacchetto vale
// "|||", come in jarm.py; err e' non nil solo se nessuna connessione e'
// riuscita.
func CalcolaJARM(apri apriFunc, host string, timeout time.Duration, prima func() bool) (string, []string, error) {
	grezzo := make([]string, 0, len(sondeJARM))
	riuscite := 0
	var ultimo error
	for _, s := range sondeJARM {
		if prima != nil && !prima() {
			return "", grezzo, errBudget
		}
		c, err := apri()
		if err != nil {
			ultimo = err
			grezzo = append(grezzo, "|||")
			continue
		}
		riuscite++
		_ = c.SetDeadline(time.Now().Add(timeout))
		if _, err := c.Write(pacchettoJARM(s, host)); err != nil {
			c.Close()
			grezzo = append(grezzo, "|||")
			continue
		}
		d := leggiRispostaJARM(c)
		c.Close()
		grezzo = append(grezzo, letturaJARM(d))
	}
	if riuscite == 0 {
		if ultimo == nil {
			ultimo = io.ErrUnexpectedEOF
		}
		return "", grezzo, ultimo
	}
	return HashJARM(grezzo), grezzo, nil
}
