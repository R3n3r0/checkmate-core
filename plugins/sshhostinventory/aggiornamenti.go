package main

import (
	"regexp"
	"strconv"
	"strings"
)

// ParseApt conta le righe "Inst" della simulazione; e' di sicurezza un
// aggiornamento la cui origine contiene "security" (Debian-Security,
// jammy-security).
func ParseApt(b []byte) *Aggiornamenti {
	a := &Aggiornamenti{Strumento: "apt-get"}
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, "Inst ") {
			continue
		}
		a.Totale++
		if strings.Contains(strings.ToLower(l), "security") {
			a.Sicurezza++
			if f := strings.Fields(l); len(f) > 1 && len(a.Esempi) < maxEsempi {
				a.Esempi = append(a.Esempi, campo(f[1], 128))
			}
		}
	}
	return a
}

// ParseCheckUpdate conta le righe "nome.arch versione repository" di
// dnf/yum check-update --security.
func ParseCheckUpdate(b []byte, strumento string) *Aggiornamenti {
	a := &Aggiornamenti{Strumento: strumento}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) != 3 || !strings.Contains(f[0], ".") || strings.HasSuffix(f[0], ":") {
			continue
		}
		a.Totale++
		a.Sicurezza++
		if len(a.Esempi) < maxEsempi {
			a.Esempi = append(a.Esempi, campo(f[0], 128))
		}
	}
	return a
}

var reZypper = regexp.MustCompile(`(\d+) patch(?:es)? needed \((\d+) security patch`)

// ParseZypper legge "N patches needed (M security patches)"; l'exit status
// conferma (101 = patch di sicurezza, 100 = solo altre, 0 = nessuna).
func ParseZypper(b []byte, stato int) *Aggiornamenti {
	a := &Aggiornamenti{Strumento: "zypper"}
	if m := reZypper.FindSubmatch(b); m != nil {
		a.Totale, _ = strconv.Atoi(string(m[1]))
		a.Sicurezza, _ = strconv.Atoi(string(m[2]))
	}
	if stato == 101 && a.Sicurezza == 0 {
		a.Sicurezza = 1
	}
	if stato == 0 {
		a.Totale, a.Sicurezza = 0, 0
	}
	return a
}
