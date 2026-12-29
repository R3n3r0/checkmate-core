package main

import (
	"fmt"
	"sort"
	"strings"
)

type indice struct {
	pieni map[string][]*Dispositivo
	corti map[string][]*Dispositivo
	ip    map[string][]*Dispositivo
	usati map[*Dispositivo]bool
}

func indicizza(l []*Dispositivo) *indice {
	ix := &indice{pieni: map[string][]*Dispositivo{}, corti: map[string][]*Dispositivo{}, ip: map[string][]*Dispositivo{}, usati: map[*Dispositivo]bool{}}
	for _, d := range l {
		if d.Nome != "" {
			if strings.Contains(d.Nome, ".") {
				ix.pieni[d.Nome] = append(ix.pieni[d.Nome], d)
			}
			ix.corti[corto(d.Nome)] = append(ix.corti[corto(d.Nome)], d)
		}
		for _, ip := range d.IP {
			ix.ip[ip] = append(ix.ip[ip], d)
		}
	}
	return ix
}

func corto(n string) string {
	c, _, _ := strings.Cut(n, ".")
	return c
}

// Match e' l'esito del confronto di un host con una fonte.
type Match struct {
	Dispositivo *Dispositivo
	Base        string // fqdn, name, ip
	Incerto     string
	Duplicati   int
}

// cerca associa un host ai dispositivi di una fonte. Piu' dispositivi con lo
// stesso nome (una macchina reinstallata compare due volte in Defender) sono
// la stessa macchina: vale il piu' recente.
func (ix *indice) cerca(v *Voce, soloIPScoperti bool) Match {
	scegli := func(l []*Dispositivo, base string) Match {
		sort.SliceStable(l, func(i, j int) bool { return l[i].Visto.After(l[j].Visto) })
		for _, d := range l {
			ix.usati[d] = true
		}
		return Match{Dispositivo: l[0], Base: base, Duplicati: len(l) - 1}
	}
	stessoNome := func(l []*Dispositivo) bool {
		for _, d := range l[1:] {
			if d.Nome != l[0].Nome {
				return false
			}
		}
		return true
	}
	// 1. FQDN esatto.
	var trovati []*Dispositivo
	for _, n := range v.Nomi {
		if strings.Contains(n, ".") {
			trovati = append(trovati, ix.pieni[n]...)
		}
	}
	if len(trovati) > 0 {
		if !stessoNome(trovati) {
			return Match{Incerto: "l'host ha piu' nomi che corrispondono a dispositivi diversi"}
		}
		return scegli(trovati, "fqdn")
	}
	// 2. Nome breve, solo se uno dei due lati non ha il dominio: web.dmz e
	// web.corp sono due macchine diverse.
	var compatibili []*Dispositivo
	conflitto := ""
	for _, n := range v.Nomi {
		for _, d := range ix.corti[corto(n)] {
			if strings.Contains(n, ".") && strings.Contains(d.Nome, ".") {
				conflitto = d.Nome
				continue
			}
			compatibili = append(compatibili, d)
		}
	}
	if len(compatibili) > 0 {
		if !stessoNome(compatibili) {
			return Match{Incerto: fmt.Sprintf("piu' dispositivi con il nome breve %s", corto(compatibili[0].Nome))}
		}
		return scegli(compatibili, "name")
	}
	if conflitto != "" {
		return Match{Incerto: "un dispositivo ha lo stesso nome breve in un altro dominio (" + conflitto + ")"}
	}
	// 3. IP. Gli indirizzi cambiano (DHCP): un IP condiviso da dispositivi
	// diversi non decide.
	trovati = nil
	for _, ip := range v.IP {
		trovati = append(trovati, ix.ip[ip]...)
	}
	if len(trovati) > 0 {
		if !stessoNome(trovati) {
			return Match{Incerto: "piu' dispositivi riportano lo stesso IP"}
		}
		return scegli(trovati, "ip")
	}
	if len(v.Nomi) == 0 && !soloIPScoperti {
		return Match{Incerto: "host noto solo per IP e nessun dispositivo riporta quell'indirizzo"}
	}
	return Match{}
}
