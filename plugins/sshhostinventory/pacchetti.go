package main

import "strings"

// ParseDpkg legge l'uscita di cmdDpkg. Tiene i soli pacchetti installati (la
// seconda lettera di Status-Abbrev e' "i"); il sorgente vuoto vale il
// pacchetto stesso.
func ParseDpkg(b []byte) []Pacchetto {
	var out []Pacchetto
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, "\t")
		if len(f) < 6 {
			continue
		}
		st := f[5]
		if len(st) < 2 || st[1] != 'i' {
			continue
		}
		p := Pacchetto{Nome: campo(f[0], 128), Versione: campo(f[1], 128), Sorgente: campo(f[2], 128), VersioneSorgente: campo(f[3], 128), Arch: campo(f[4], 32)}
		if p.Nome == "" || p.Versione == "" {
			continue
		}
		if p.Sorgente == "" {
			p.Sorgente = p.Nome
		}
		if p.VersioneSorgente == "" {
			p.VersioneSorgente = p.Versione
		}
		out = append(out, p)
	}
	return out
}

// ParseRpm legge l'uscita di cmdRpm. La versione e' [epoca:]versione-release,
// con l'epoca solo se valorizzata; il sorgente si ricava dal nome dell'SRPM
// (nome-versione-release.src.rpm).
func ParseRpm(b []byte) []Pacchetto {
	var out []Pacchetto
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		if len(f) < 6 {
			continue
		}
		nome, epoca, ver, rel := campo(f[0], 128), campo(f[1], 16), campo(f[2], 64), campo(f[3], 64)
		if nome == "" || ver == "" || nome == "gpg-pubkey" {
			continue
		}
		pre := ""
		if epoca != "" && epoca != "(none)" && epoca != "0" {
			pre = epoca + ":"
		}
		versione := pre + ver
		if rel != "" {
			versione += "-" + rel
		}
		p := Pacchetto{Nome: nome, Versione: versione, Arch: campo(f[4], 32), Sorgente: nome, VersioneSorgente: versione}
		srpm := strings.TrimSuffix(strings.TrimSuffix(campo(f[5], 200), ".rpm"), ".src")
		if parti := strings.Split(srpm, "-"); len(parti) >= 3 && srpm != "(none)" {
			p.Sorgente = strings.Join(parti[:len(parti)-2], "-")
			p.VersioneSorgente = pre + parti[len(parti)-2] + "-" + parti[len(parti)-1]
		}
		out = append(out, p)
	}
	return out
}

// ParseApk legge /lib/apk/db/installed: blocchi separati da una riga vuota,
// con P: nome, V: versione, A: architettura, o: origine (il sorgente).
func ParseApk(b []byte) []Pacchetto {
	var out []Pacchetto
	var cur Pacchetto
	chiudi := func() {
		if cur.Nome != "" && cur.Versione != "" {
			if cur.Sorgente == "" {
				cur.Sorgente = cur.Nome
			}
			cur.VersioneSorgente = cur.Versione
			out = append(out, cur)
		}
		cur = Pacchetto{}
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" {
			chiudi()
			continue
		}
		if len(l) < 2 || l[1] != ':' {
			continue
		}
		x := campo(l[2:], 128)
		switch l[0] {
		case 'P':
			cur.Nome = x
		case 'V':
			cur.Versione = x
		case 'A':
			cur.Arch = x
		case 'o':
			cur.Sorgente = x
		}
	}
	chiudi()
	return out
}
