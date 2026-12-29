package main

import (
	"regexp"
	"strconv"
	"strings"
)

// interpretaEHLO legge le estensioni: la prima riga e' il saluto.
func (ris *Risultato) interpretaEHLO(righe []string) {
	if len(righe) <= 1 {
		ris.Estensioni = []string{}
		return
	}
	for _, r := range righe[1:] {
		if len(ris.Estensioni) >= maxEstensioni {
			break
		}
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		ris.Estensioni = append(ris.Estensioni, tronca(r, 200))
		campi := strings.Fields(strings.ToUpper(r))
		switch campi[0] {
		case "STARTTLS":
			ris.StartTLS = true
		case "VRFY":
			ris.VRFYAnnunciato = true
		case "EXPN":
			ris.EXPNAnnunciato = true
		case "SIZE":
			if len(campi) > 1 {
				if n, err := strconv.ParseInt(campi[1], 10, 64); err == nil && n >= 0 {
					ris.Size = n
				}
			} else {
				ris.Size = 0
			}
		}
	}
	ris.AuthPrimaTLS = authDa(righe[1:])
}

// authDa estrae i meccanismi da "AUTH PLAIN LOGIN" e dalla forma storica
// "AUTH=PLAIN LOGIN", senza duplicati.
func authDa(righe []string) []string {
	visti := map[string]bool{}
	out := []string{}
	for _, r := range righe {
		u := strings.ToUpper(strings.TrimSpace(r))
		var resto string
		switch {
		case strings.HasPrefix(u, "AUTH "):
			resto = u[5:]
		case strings.HasPrefix(u, "AUTH="):
			resto = u[5:]
		default:
			continue
		}
		for _, m := range strings.Fields(resto) {
			if len(out) >= maxEstensioni {
				return out
			}
			if !visti[m] {
				visti[m] = true
				out = append(out, tronca(m, 40))
			}
		}
	}
	return out
}

// softwareNoti riconosce il software dal banner. L'ordine conta: il primo che
// corrisponde vince.
var softwareNoti = []struct {
	re   *regexp.Regexp
	nome string
}{
	{regexp.MustCompile(`(?i)\bExim\s+([0-9][0-9.]*)`), "Exim"},
	{regexp.MustCompile(`(?i)\bSendmail\s+([0-9][0-9./A-Za-z]*)`), "Sendmail"},
	{regexp.MustCompile(`(?i)\bPostfix\b()`), "Postfix"},
	{regexp.MustCompile(`(?i)\bOpenSMTPD\b()`), "OpenSMTPD"},
	{regexp.MustCompile(`(?i)\bMicrosoft ESMTP MAIL Service(?:, Version: ([0-9.]+))?`), "Microsoft Exchange"},
	{regexp.MustCompile(`(?i)\bqmail\b()`), "qmail"},
	{regexp.MustCompile(`(?i)\bHaraka(?:/([0-9.]+))?`), "Haraka"},
	{regexp.MustCompile(`(?i)\bMDaemon\s+([0-9][0-9.]*)?`), "MDaemon"},
}

// Software ritorna "nome versione" se il banner rivela il software.
func Software(banner string) string {
	for _, s := range softwareNoti {
		if m := s.re.FindStringSubmatch(banner); m != nil {
			if len(m) > 1 && m[1] != "" {
				return s.nome + " " + m[1]
			}
			return s.nome
		}
	}
	return ""
}
