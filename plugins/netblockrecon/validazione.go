package main

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/enrich"
)

// seme e' un seme validato.
type seme struct {
	Testo   string // forma canonica: AS64500, 203.0.113.0/24, 203.0.113.7, org:...
	Tipo    string
	ASN     int64
	Pref    netip.Prefix // per cidr e ip
	Ricerca string       // per org
}

// validaSeme riconosce un ASN, un CIDR, un IP o org:<testo>.
func validaSeme(s string) (seme, error) {
	t := strings.TrimSpace(s)
	if t == "" || len(t) > 200 {
		return seme{}, fmt.Errorf("seme vuoto o troppo lungo")
	}
	if testo, ok := cutPrefixFold(t, "org:"); ok {
		testo = strings.TrimSpace(testo)
		if n := len([]rune(testo)); n < 3 || n > maxTestoOrg || strings.ContainsAny(testo, "\r\n\t\x00") {
			return seme{}, fmt.Errorf("seme %q: dopo org: serve un nome di 3-%d caratteri", enrich.Tronca(t, 60), maxTestoOrg)
		}
		return seme{Testo: "org:" + testo, Tipo: semeOrg, Ricerca: testo}, nil
	}
	if num, ok := cutPrefixFold(t, "AS"); ok {
		n, err := strconv.ParseInt(num, 10, 64)
		if err != nil || n < 1 || n > 4294967295 {
			return seme{}, fmt.Errorf("seme %q: ASN non valido (atteso AS seguito da 1-4294967295)", enrich.Tronca(t, 60))
		}
		return seme{Testo: "AS" + strconv.FormatInt(n, 10), Tipo: semeASN, ASN: n}, nil
	}
	if strings.Contains(t, "/") {
		p, err := netip.ParsePrefix(t)
		if err != nil || p.Addr().Zone() != "" {
			return seme{}, fmt.Errorf("seme %q: CIDR non valido", enrich.Tronca(t, 60))
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-unmapBits(p)).Masked()
		if (p.Addr().Is4() && p.Bits() < minBitsIPv4) || (p.Addr().Is6() && p.Bits() < minBitsIPv6) {
			return seme{}, fmt.Errorf("seme %q: rete troppo grande (al minimo /%d IPv4, /%d IPv6)", enrich.Tronca(t, 60), minBitsIPv4, minBitsIPv6)
		}
		return seme{Testo: p.String(), Tipo: semeCIDR, Pref: p}, nil
	}
	ip, err := netip.ParseAddr(strings.Trim(t, "[]"))
	if err != nil || ip.Zone() != "" {
		return seme{}, fmt.Errorf("seme %q non riconosciuto: atteso AS64500, 203.0.113.0/24, un IP o org:<nome>", enrich.Tronca(t, 60))
	}
	ip = ip.Unmap()
	return seme{Testo: ip.String(), Tipo: semeIP, Pref: netip.PrefixFrom(ip, ip.BitLen())}, nil
}

// unmapBits: un ::ffff:a.b.c.d/n IPv4-mapped diventa a.b.c.d/(n-96).
func unmapBits(p netip.Prefix) int {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return 96
	}
	return 0
}

func cutPrefixFold(s, pre string) (string, bool) {
	if len(s) >= len(pre) && strings.EqualFold(s[:len(pre)], pre) {
		return s[len(pre):], true
	}
	return s, false
}

func aggiungiSeme(l []seme, s seme) []seme {
	for _, x := range l {
		if x.Testo == s.Testo {
			return l
		}
	}
	return append(l, s)
}

// ValidaResolver accetta "ip:porta" o "ip" (porta 53) e rifiuta cio' che
// netguard non lascerebbe raggiungere.
func ValidaResolver(s string) (string, error) {
	s = strings.TrimSpace(s)
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		ip, err2 := netip.ParseAddr(strings.Trim(s, "[]"))
		if err2 != nil || ip.Zone() != "" {
			return "", fmt.Errorf("resolver non valido: %q — atteso un IP con porta facoltativa, es. 1.1.1.1 o 9.9.9.9:53", enrich.Tronca(s, 60))
		}
		ap = netip.AddrPortFrom(ip, 53)
	}
	if ap.Port() == 0 {
		return "", fmt.Errorf("resolver non valido: porta 0")
	}
	if err := verificaIP(ap.Addr()); err != nil {
		return "", fmt.Errorf("resolver non ammesso: %w", err)
	}
	return ap.String(), nil
}
