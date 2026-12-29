package main

import (
	"fmt"
	"net/netip"
	"strings"
)

// Motivi per cui un candidato resta fuori dallo scope.
const (
	motivoEscluso     = "excluded"          // corrisponde a una voce di exclude
	motivoProvider    = "excluded-provider" // IP di un provider in exclude_providers
	motivoFuori       = "outside-scope"     // nessun dominio o CIDR dello scope lo contiene
	motivoSenzaDomini = "no-domain-scope"   // un nome, con uno scope fatto solo di CIDR
)

// ambito e' lo scope gia' validato.
type ambito struct {
	domini      []string
	reti        []netip.Prefix
	escDomini   []string
	escNomi     map[string]bool
	escReti     []netip.Prefix
	escProvider map[string]bool
}

// nuovoAmbito valida domains, cidrs, exclude e exclude_providers.
func nuovoAmbito(cfg config, providerNoti []string) (ambito, error) {
	a := ambito{escNomi: map[string]bool{}, escProvider: map[string]bool{}}
	for _, d := range cfg.Domains {
		n, ok := NormalizzaNome(d)
		if !ok {
			return a, fmt.Errorf("domains: %q non e' un dominio (es. example.com)", tronca(d, 80))
		}
		a.domini = append(a.domini, n)
	}
	for _, r := range cfg.CIDRs {
		p, err := prefisso(r)
		if err != nil {
			return a, fmt.Errorf("cidrs: %w", err)
		}
		if (p.Addr().Is4() && p.Bits() < minBitsIPv4) || (p.Addr().Is6() && p.Bits() < minBitsIPv6) {
			return a, fmt.Errorf("cidrs: %s e' troppo ampio (al minimo /%d per IPv4, /%d per IPv6)", p, minBitsIPv4, minBitsIPv6)
		}
		a.reti = append(a.reti, p)
	}
	if len(a.domini) == 0 && len(a.reti) == 0 {
		return a, fmt.Errorf("scope vuoto: indica almeno un dominio in domains o una rete in cidrs. Senza scope nessun asset puo' passare agli scanner")
	}
	for _, e := range cfg.Exclude {
		e = strings.TrimSpace(e)
		if p, err := prefisso(e); err == nil {
			a.escReti = append(a.escReti, p)
			continue
		}
		esatto := !strings.HasPrefix(e, "*.") && !strings.HasPrefix(e, ".")
		n, ok := NormalizzaNome(strings.TrimPrefix(e, "."))
		if !ok {
			return a, fmt.Errorf("exclude: %q non e' un nome, un dominio (*.example.com), un IP o un CIDR", tronca(e, 80))
		}
		if esatto {
			a.escNomi[n] = true
		} else {
			a.escDomini = append(a.escDomini, n)
		}
	}
	for _, p := range cfg.ExcludeProviders {
		p = strings.ToLower(strings.TrimSpace(p))
		noto := false
		for _, x := range providerNoti {
			noto = noto || x == p
		}
		if !noto {
			return a, fmt.Errorf("exclude_providers: %q sconosciuto (ammessi %s)", tronca(p, 40), strings.Join(providerNoti, ", "))
		}
		a.escProvider[p] = true
	}
	return a, nil
}

// prefisso accetta un CIDR o un IP singolo (/32, /128).
func prefisso(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	return netip.Prefix{}, fmt.Errorf("%q non e' un CIDR (es. 203.0.113.0/24)", tronca(s, 80))
}

// nomeEscluso dice se il nome rientra nelle esclusioni.
func (a ambito) nomeEscluso(n string) bool {
	if a.escNomi[n] {
		return true
	}
	for _, d := range a.escDomini {
		if suffisso(n, d) {
			return true
		}
	}
	return false
}

// valuta decide se un candidato e' nello scope. Le esclusioni vincono sempre.
// Un nome non si risolve: lo decidono solo domains ed exclude; un IP solo
// cidrs, exclude ed exclude_providers.
func (a ambito) valuta(c candidato, provider []string) (bool, string) {
	if c.IP.IsValid() {
		for _, p := range a.escReti {
			if p.Contains(c.IP) {
				return false, motivoEscluso
			}
		}
		for _, pr := range provider {
			if a.escProvider[pr] {
				return false, motivoProvider
			}
		}
		for _, p := range a.reti {
			if p.Contains(c.IP) {
				return true, ""
			}
		}
		return false, motivoFuori
	}
	if a.nomeEscluso(c.Host) {
		return false, motivoEscluso
	}
	if len(a.domini) == 0 {
		return false, motivoSenzaDomini
	}
	for _, d := range a.domini {
		if suffisso(c.Host, d) {
			return true, ""
		}
	}
	return false, motivoFuori
}
