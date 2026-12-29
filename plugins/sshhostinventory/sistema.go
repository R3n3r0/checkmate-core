package main

import (
	"bufio"
	"bytes"
	"regexp"
	"strings"
	"unicode"
)

// pulisci toglie i caratteri di controllo: l'uscita arriva dall'host
// inventariato e finisce in risultati e finding.
func pulisci(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' {
			return r
		}
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
}

func campo(s string, n int) string { return strings.TrimSpace(trunc(pulisci(s), n)) }

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// ParseOSRelease legge le coppie CHIAVE=valore di os-release (valori anche
// tra virgolette).
func ParseOSRelease(b []byte) *Sistema {
	v := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, x, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		x = strings.TrimSpace(x)
		if len(x) >= 2 && (x[0] == '"' || x[0] == '\'') && x[len(x)-1] == x[0] {
			x = x[1 : len(x)-1]
		}
		v[strings.TrimSpace(k)] = campo(x, 120)
	}
	s := &Sistema{
		ID:       strings.ToLower(v["ID"]),
		Versione: v["VERSION_ID"],
		Nome:     v["NAME"],
		Testo:    v["PRETTY_NAME"],
	}
	if s.Testo == "" {
		s.Testo = strings.TrimSpace(v["NAME"] + " " + v["VERSION"])
	}
	for _, x := range strings.Fields(strings.ToLower(v["ID_LIKE"])) {
		s.Simili = append(s.Simili, x)
	}
	s.LTS = strings.Contains(strings.ToUpper(v["VERSION"]), "LTS")
	if !idValido.MatchString(s.ID) {
		s.ID = ""
	}
	return s
}

var idValido = regexp.MustCompile(`^[a-z0-9._-]{1,40}$`)

func maggiore(v string) string {
	m, _, _ := strings.Cut(v, ".")
	return m
}

// EcosistemaOSV e' l'ecosistema con cui OSV indicizza la distribuzione, con
// la release: "Debian:12", "Ubuntu:22.04:LTS", "Alpine:v3.20". Vuoto se OSV
// non ha un ecosistema per la release o se la forma richiede dati che
// os-release non da' (Red Hat vuole anche il repository).
func EcosistemaOSV(s *Sistema) string {
	if s == nil || s.Versione == "" {
		return ""
	}
	v := s.Versione
	switch s.ID {
	case "debian":
		return "Debian:" + maggiore(v)
	case "ubuntu":
		if s.LTS {
			return "Ubuntu:" + v + ":LTS"
		}
		return "Ubuntu:" + v
	case "alpine":
		p := strings.Split(v, ".")
		if len(p) < 2 {
			return ""
		}
		return "Alpine:v" + p[0] + "." + p[1]
	case "rocky":
		return "Rocky Linux:" + maggiore(v)
	case "almalinux":
		return "AlmaLinux:" + maggiore(v)
	case "opensuse-leap":
		return "openSUSE:Leap " + v
	case "sles":
		m, sp, _ := strings.Cut(v, ".")
		if sp == "" || sp == "0" {
			return "SUSE:Linux Enterprise Server " + m
		}
		return "SUSE:Linux Enterprise Server " + m + " SP" + sp
	}
	return ""
}

// ParseSSHD legge "chiave valore" di sshd -T, con le chiavi in minuscolo.
// Le chiavi ripetute (listenaddress, hostkey) si uniscono con una virgola.
func ParseSSHD(b []byte) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if !ok || k == "" {
			continue
		}
		k, v = strings.ToLower(campo(k, 64)), campo(v, 256)
		if prima, c := out[k]; c {
			if len(prima) < 1024 {
				out[k] = prima + "," + v
			}
			continue
		}
		if len(out) >= 500 {
			break
		}
		out[k] = v
	}
	return out
}
