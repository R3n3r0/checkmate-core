package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

func (p *Passivo) registra(proto string, ip netip.Addr, nomi []string, inScope func(netip.Addr) (string, bool)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Ricevuti[proto]++
	if p.locali[ip] {
		return
	}
	asset, ok := inScope(ip)
	if !ok {
		p.FuoriScope++
		return
	}
	e := p.Emittenti[ip]
	if e == nil {
		if len(p.Emittenti) >= maxSorgenti {
			return
		}
		e = &Emittente{Asset: asset, Conteggi: map[string]int{}, Nomi: map[string][]string{}}
		p.Emittenti[ip] = e
	}
	e.Conteggi[proto]++
	for _, n := range nomi {
		e.Nomi[proto] = aggiungiUnico(e.Nomi[proto], n, maxNomiQuery)
	}
}

// interpretaQuery dice se il datagramma e' una query del protocollo e
// quali nomi chiede.
func interpretaQuery(proto string, b []byte) ([]string, bool) {
	switch proto {
	case "nbns":
		return queryNBNS(b)
	case "llmnr", "mdns":
		// LLMNR ha lo stesso formato di DNS (con i flag C e T al posto di
		// AA e TC): miekg/dns lo legge senza differenze.
		m := new(dns.Msg)
		if m.Unpack(b) != nil || m.Response || m.Opcode != dns.OpcodeQuery || len(m.Question) == 0 {
			return nil, false
		}
		var nomi []string
		for _, q := range m.Question {
			n := pulisci(strings.TrimSuffix(strings.ToLower(q.Name), "."), maxNomeQuery)
			nomi = aggiungiUnico(nomi, n, maxNomiQuery)
		}
		return nomi, true
	}
	return nil, false
}

// queryNBNS riconosce una name query NBT-NS (opcode 0, QR 0, una domanda di
// tipo NB) e decodifica il nome chiesto.
func queryNBNS(b []byte) ([]string, bool) {
	if len(b) < 12+34+4 || b[2]&0x80 != 0 || (b[2]>>3)&0x0f != 0 || binary.BigEndian.Uint16(b[4:]) != 1 {
		return nil, false
	}
	if b[12] != 32 {
		return nil, false
	}
	enc := b[13 : 13+32]
	if binary.BigEndian.Uint16(b[13+32+1:]) != 0x20 {
		return nil, false // NBSTAT o altro: non e' una risoluzione di nome
	}
	nome := make([]byte, 16)
	for i := 0; i < 16; i++ {
		a, c := enc[2*i]-'A', enc[2*i+1]-'A'
		if a > 15 || c > 15 {
			return nil, false
		}
		nome[i] = a<<4 | c
	}
	n := pulisci(strings.TrimRight(string(nome[:15]), " \x00"), 15)
	if n == "" || n == "*" {
		return nil, false
	}
	return []string{fmt.Sprintf("%s<%02x>", strings.ToLower(n), nome[15])}, true
}

// incompleto dice se l'ascolto non ha un esito certo, e perche'.
func (p *Passivo) incompleto() (bool, string) {
	if p.Interrotto {
		return true, "ascolto passivo interrotto"
	}
	var motivi []string
	for _, proto := range p.Protocolli {
		if e := p.Errori[proto]; e != "" {
			motivi = append(motivi, proto+": "+e)
		}
	}
	if len(motivi) > 0 {
		return true, "ascolto passivo non completo (" + strings.Join(motivi, "; ") + ")"
	}
	return false, ""
}
