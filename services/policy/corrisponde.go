package policy

import (
	"net/netip"
	"strings"
)

// String è il modello in forma normalizzata: il nome, *.dominio,
// l'indirizzo, la rete o "*".
func (m Modello) String() string {
	switch m.Tipo {
	case ModelloNome:
		return m.Nome
	case ModelloSottodomini:
		return "*." + m.Nome
	case ModelloIndirizzo:
		return m.Indirizzo.String()
	case ModelloRete:
		return m.Rete.String()
	case ModelloTutti:
		return "*"
	}
	return ""
}

// Corrisponde dice se l'host sta nel modello. host è già normalizzato: con
// NormalizzaHost per i legami dei segreti, in minuscolo e senza punto
// finale, senza zona né prefisso IPv4-mapped, per il perimetro.
func (m Modello) Corrisponde(host string) bool {
	if host == "" {
		return false
	}
	if m.rigoroso {
		if a, err := netip.ParseAddr(host); err == nil {
			a = a.Unmap()
			switch {
			case IndirizzoVietato(a):
				return false
			case m.Tipo == ModelloIndirizzo:
				return m.Indirizzo == a
			case m.Tipo == ModelloRete:
				return m.Rete.Contains(a)
			}
			return m.Tipo == ModelloTutti
		}
	}
	switch m.Tipo {
	case ModelloTutti:
		return true
	case ModelloNome:
		return m.Nome == host
	case ModelloSottodomini:
		return strings.HasSuffix(host, "."+m.Nome) && len(host) > len(m.Nome)+1
	case ModelloRete:
		ip, err := netip.ParseAddr(host)
		return err == nil && m.Rete.Contains(ip.Unmap())
	}
	return false
}

// CorrispondeRete dice se tutta la rete r sta nel modello: in una rete del
// modello che la contiene, o, se r è un solo indirizzo, nell'indirizzo del
// modello. È il confronto del perimetro per un argomento CIDR.
func (m Modello) CorrispondeRete(r netip.Prefix) bool {
	switch m.Tipo {
	case ModelloTutti:
		return r.IsValid()
	case ModelloRete:
		return r.IsValid() && m.Rete.Bits() <= r.Bits() && m.Rete.Contains(r.Addr())
	case ModelloIndirizzo:
		return r.IsSingleIP() && m.Indirizzo == r.Addr().Unmap()
	}
	return false
}

// Corrisponde applica un modello di legame segreto-host (host esatto,
// *.dominio, rete CIDR o *) a un host già normalizzato con NormalizzaHost.
// È la lettura di OpzioniSegreti: un modello non valido non corrisponde a
// niente.
func Corrisponde(modello, host string) bool {
	m, err := ParseModello(modello, OpzioniSegreti)
	return err == nil && m.Corrisponde(host)
}
