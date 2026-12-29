package main

import (
	"net/netip"
	"sort"
	"strings"
)

// inventario e' l'elenco dichiarato degli asset noti.
type inventario struct {
	nomi   map[string]bool
	domini []string // voci *.example.com
	ip     map[netip.Addr]bool
	reti   []netip.Prefix
	voci   int
}

func nuovoInventario() *inventario {
	return &inventario{nomi: map[string]bool{}, ip: map[netip.Addr]bool{}}
}

// aggiungi registra una voce dell'inventario: nome, *.dominio, IP, CIDR o URL.
func (inv *inventario) aggiungi(s string) bool {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "*.") {
		if n, ok := NormalizzaNome(s[2:]); ok {
			inv.domini = append(inv.domini, n)
			inv.voci++
			return true
		}
		return false
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		inv.reti = append(inv.reti, p.Masked())
		inv.voci++
		return true
	}
	c, _, ok := classifica(s)
	if !ok {
		return false
	}
	if c.IP.IsValid() {
		inv.ip[c.IP] = true
	} else {
		inv.nomi[c.Host] = true
	}
	inv.voci++
	return true
}

// contiene dice se l'host (nome o IP) e' nell'inventario.
func (inv *inventario) contiene(c candidato) bool {
	if c.IP.IsValid() {
		if inv.ip[c.IP] {
			return true
		}
		for _, p := range inv.reti {
			if p.Contains(c.IP) {
				return true
			}
		}
		return false
	}
	if inv.nomi[c.Host] {
		return true
	}
	for _, d := range inv.domini {
		if c.Host != d && strings.HasSuffix(c.Host, "."+d) {
			return true
		}
	}
	return false
}

// ordinaCandidati: prima i nomi in ordine alfabetico, poi gli IP in ordine
// numerico, poi le URL.
func ordinaCandidati(cs []*voce) {
	rango := map[string]int{tipoNome: 0, tipoIP: 1, tipoURL: 2}
	sort.SliceStable(cs, func(i, j int) bool {
		a, b := cs[i], cs[j]
		if a.Tipo != b.Tipo {
			return rango[a.Tipo] < rango[b.Tipo]
		}
		if a.Tipo == tipoIP {
			return a.IP.Less(b.IP)
		}
		return a.Valore < b.Valore
	})
}
