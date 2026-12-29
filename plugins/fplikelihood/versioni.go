package main

import (
	"strconv"
	"strings"
)

// Il confronto delle versioni e' quello esatto delle due famiglie: dpkg per
// Debian e Ubuntu (Debian Policy 5.6.12), rpmvercmp per Red Hat. Qui un
// confronto approssimato non va bene: dire "corretta" a una versione che non
// lo e' vuol dire proporre come falso positivo una vulnerabilita' vera.

// --- dpkg ---

// spezzaDpkg divide [epoca:]upstream[-revisione]. Senza epoca vale 0, senza
// revisione la stringa vuota (che dpkg confronta come "0").
func spezzaDpkg(v string) (int, string, string, bool) {
	v = strings.TrimSpace(v)
	epoca := 0
	conEpoca := false
	if i := strings.IndexByte(v, ':'); i > 0 {
		n, err := strconv.Atoi(v[:i])
		if err == nil && n >= 0 {
			epoca, conEpoca, v = n, true, v[i+1:]
		}
	}
	up, rev := v, ""
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		up, rev = v[:i], v[i+1:]
	}
	return epoca, up, rev, conEpoca
}

// ordineDpkg e' il peso di un carattere nella parte non numerica: la tilde
// viene prima di tutto, anche della fine della stringa; le lettere prima
// degli altri simboli.
func ordineDpkg(c byte) int {
	switch {
	case c == '~':
		return -1
	case c >= '0' && c <= '9':
		return 0
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		return int(c)
	}
	return int(c) + 256
}

func cifra(c byte) bool { return c >= '0' && c <= '9' }

// verrevcmp e' il confronto di dpkg fra due upstream o due revisioni.
func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		diff := 0
		for (i < len(a) && !cifra(a[i])) || (j < len(b) && !cifra(b[j])) {
			ca, cb := 0, 0
			if i < len(a) {
				ca = ordineDpkg(a[i])
			}
			if j < len(b) {
				cb = ordineDpkg(b[j])
			}
			if ca != cb {
				return segno(ca - cb)
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		for i < len(a) && cifra(a[i]) && j < len(b) && cifra(b[j]) {
			if diff == 0 {
				diff = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && cifra(a[i]) {
			return 1
		}
		if j < len(b) && cifra(b[j]) {
			return -1
		}
		if diff != 0 {
			return segno(diff)
		}
	}
	return 0
}

// ConfrontaDpkg confronta due versioni Debian. eredita fa valere per a
// l'epoca di b quando a non ne ha: e' il caso di una versione letta da un
// banner ("OpenSSH_9.2p1 Debian-2+deb12u3"), che l'epoca non la scrive.
func ConfrontaDpkg(a, b string, eredita bool) int {
	ea, ua, ra, ca := spezzaDpkg(a)
	eb, ub, rb, _ := spezzaDpkg(b)
	if eredita && !ca {
		ea = eb
	}
	if ea != eb {
		return segno(ea - eb)
	}
	if c := verrevcmp(ua, ub); c != 0 {
		return c
	}
	return verrevcmp(ra, rb)
}

func segno(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
