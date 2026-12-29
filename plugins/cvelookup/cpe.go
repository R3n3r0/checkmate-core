package main

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// CPE e' un nome CPE scomposto negli undici componenti della versione 2.3:
// part, vendor, product, version, update, edition, language, sw_edition,
// target_sw, target_hw, other. "*" vale ANY, "-" vale NA.
type CPE [11]string

const (
	cPart = iota
	cVendor
	cProduct
	cVersion
	cUpdate
	cEdition
)

// String rende il nome nel formato 2.3 (formatted string).
func (c CPE) String() string {
	return "cpe:2.3:" + strings.Join(c[:], ":")
}

// componenteValido e' cio' che puo' stare in un componente 2.3 dopo la
// conversione: caratteri alfanumerici, i tre ammessi senza escape e le
// sequenze di escape.
var componenteValido = regexp.MustCompile(`^(\*|-|([A-Za-z0-9._-]|\\[^A-Za-z0-9])+)$`)

// ParseCPE accetta un CPE 2.2 (URI, "cpe:/a:openbsd:openssh:8.2p1", la forma
// di nmap) o 2.3 ("cpe:2.3:a:..."), e lo riporta sempre a 2.3.
func ParseCPE(s string) (CPE, error) {
	s = strings.TrimSpace(s)
	var c CPE
	for i := range c {
		c[i] = "*"
	}
	if len(s) > 512 {
		return c, fmt.Errorf("CPE troppo lungo")
	}
	switch {
	case strings.HasPrefix(strings.ToLower(s), "cpe:2.3:"):
		parti := dividi23(s[len("cpe:2.3:"):])
		if len(parti) != 11 {
			return c, fmt.Errorf("CPE 2.3 con %d componenti invece di 11", len(parti))
		}
		for i, p := range parti {
			if p == "" {
				p = "*"
			}
			c[i] = strings.ToLower(p)
		}
	case strings.HasPrefix(strings.ToLower(s), "cpe:/"):
		parti := strings.Split(s[len("cpe:/"):], ":")
		if len(parti) > 7 {
			return c, fmt.Errorf("CPE 2.2 con troppi componenti")
		}
		for i, p := range parti {
			if i == cEdition && strings.HasPrefix(p, "~") {
				// Edizione "impacchettata": ~edition~sw_edition~target_sw~target_hw~other.
				sotto := strings.Split(p[1:], "~")
				if len(sotto) != 5 {
					return c, fmt.Errorf("edizione impacchettata non valida")
				}
				pos := []int{cEdition, 7, 8, 9, 10}
				for j, v := range sotto {
					conv, err := da22(v)
					if err != nil {
						return c, err
					}
					c[pos[j]] = conv
				}
				continue
			}
			conv, err := da22(p)
			if err != nil {
				return c, err
			}
			// Nel 2.2 il language sta in sesta posizione, nel 2.3 anche: gli
			// indici coincidono fino a language (6).
			c[i] = conv
		}
	default:
		return c, fmt.Errorf("non e' un CPE: atteso cpe:/... o cpe:2.3:...")
	}
	switch c[cPart] {
	case "a", "o", "h":
	default:
		return c, fmt.Errorf("parte %q non valida (attese a, o, h)", c[cPart])
	}
	for _, v := range c {
		if !componenteValido.MatchString(v) {
			return c, fmt.Errorf("componente CPE non valido: %q", v)
		}
	}
	if c[cVendor] == "*" || c[cProduct] == "*" {
		return c, fmt.Errorf("CPE senza produttore o prodotto")
	}
	return c, nil
}

// dividi23 divide sui due punti non preceduti da backslash.
func dividi23(s string) []string {
	var parti []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			cur.WriteByte(s[i])
			cur.WriteByte(s[i+1])
			i++
			continue
		}
		if s[i] == ':' {
			parti = append(parti, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(s[i])
	}
	return append(parti, cur.String())
}

// da22 converte un componente 2.2: decodifica il percent-encoding, poi
// applica l'escape del 2.3 a ogni carattere che non sia alfanumerico, "_",
// "-" o ".". Vuoto vale ANY, "-" vale NA come nel 2.2.
func da22(v string) (string, error) {
	switch v {
	case "", "*":
		return "*", nil
	case "-":
		return "-", nil
	}
	dec, err := url.PathUnescape(v)
	if err != nil {
		return "", fmt.Errorf("componente CPE 2.2 non decodificabile")
	}
	dec = strings.ToLower(dec)
	var b strings.Builder
	for _, r := range dec {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		case r < 0x21 || r > 0x7e:
			return "", fmt.Errorf("carattere non ammesso in un CPE")
		default:
			b.WriteByte('\\')
			b.WriteRune(r)
		}
	}
	return b.String(), nil
}
