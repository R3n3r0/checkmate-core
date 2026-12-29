package main

// mDNS e DNS-SD in unicast (RFC 6762, 5.5 e 6.7; RFC 6763). La query parte da
// una porta effimera verso la 5353 del dispositivo: e' una "legacy unicast
// query", a cui il responder risponde in unicast. Il primo passo chiede i
// tipi di servizio (_services._dns-sd._udp.local) e il nome .local
// dell'indirizzo; il secondo, solo a chi ha risposto, le istanze di ogni tipo
// con SRV, TXT e A nella sezione additional.

import (
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

const (
	nomeServizi  = "_services._dns-sd._udp.local."
	maxTipiMDNS  = 16
	maxIstanze   = 32
	maxTXT       = 8
	maxNomiMDNS  = 4
	maxDomandeDS = 16
)

// IstanzaMDNS e' un'istanza di servizio DNS-SD.
type IstanzaMDNS struct {
	Nome   string
	Tipo   string
	Target string
	Porta  int
	TXT    []string
}

// nomeInverso e' il nome PTR dell'indirizzo, es. 10.1.168.192.in-addr.arpa.
func nomeInverso(ip netip.Addr) string {
	n, err := dns.ReverseAddr(ip.String())
	if err != nil {
		return ""
	}
	return n
}

func pacchettoMDNSServizi(b bersaglio) []byte {
	m := new(dns.Msg)
	m.Id = dns.Id()
	m.RecursionDesired = false
	m.Question = []dns.Question{{Name: nomeServizi, Qtype: dns.TypePTR, Qclass: dns.ClassINET}}
	if inv := nomeInverso(b.ip); inv != "" {
		m.Question = append(m.Question, dns.Question{Name: inv, Qtype: dns.TypePTR, Qclass: dns.ClassINET})
	}
	out, _ := m.Pack()
	return out
}

// pacchettoMDNSIstanze chiede le istanze dei tipi in un solo messaggio, come
// fa un browser DNS-SD con piu' domande.
func pacchettoMDNSIstanze(tipi []string) []byte {
	m := new(dns.Msg)
	m.Id = dns.Id()
	m.RecursionDesired = false
	for i, t := range tipi {
		if i >= maxDomandeDS {
			break
		}
		m.Question = append(m.Question, dns.Question{Name: dns.Fqdn(t + ".local"), Qtype: dns.TypePTR, Qclass: dns.ClassINET})
	}
	out, _ := m.Pack()
	return out
}

// tipoServizio riduce "_ipp._tcp.local." a "_ipp._tcp"; vuoto se il nome
// non ha la forma di un tipo DNS-SD.
func tipoServizio(n string) string {
	n = strings.TrimSuffix(strings.ToLower(dns.Fqdn(n)), ".local.")
	parti := strings.Split(n, ".")
	if len(parti) < 2 {
		return ""
	}
	parti = parti[len(parti)-2:]
	if !strings.HasPrefix(parti[0], "_") || (parti[1] != "_tcp" && parti[1] != "_udp") || len(parti[0]) > 64 {
		return ""
	}
	return pulisci(parti[0]+"."+parti[1], 70)
}

// interpretaMDNS legge una risposta mDNS. Le informazioni di risposte
// diverse si sommano sullo stesso dispositivo.
func interpretaMDNS(d *Dispositivo, b []byte) bool {
	m := new(dns.Msg)
	if m.Unpack(b) != nil || !m.Response || m.Opcode != dns.OpcodeQuery {
		return false
	}
	rr := append(append([]dns.RR{}, m.Answer...), m.Extra...)
	if len(rr) == 0 {
		return false
	}
	inv := nomeInverso(d.IP)
	istanza := func(nome string) *IstanzaMDNS {
		nome = strings.ToLower(nome)
		for i := range d.Istanze {
			if strings.ToLower(d.Istanze[i].Nome) == nome {
				return &d.Istanze[i]
			}
		}
		if len(d.Istanze) >= maxIstanze {
			return nil
		}
		// "Stampante\ ufficio._ipp._tcp.local.": il tipo sono le ultime due
		// etichette prima di .local.
		d.Istanze = append(d.Istanze, IstanzaMDNS{Nome: pulisci(strings.TrimSuffix(nome, "."), 200), Tipo: tipoServizio(nome)})
		return &d.Istanze[len(d.Istanze)-1]
	}
	for _, r := range rr {
		switch x := r.(type) {
		case *dns.PTR:
			switch {
			case strings.EqualFold(x.Hdr.Name, nomeServizi):
				if t := tipoServizio(x.Ptr); t != "" && len(d.TipiMDNS) < maxTipiMDNS {
					d.TipiMDNS = aggiungiUnico(d.TipiMDNS, t, maxTipiMDNS)
				}
			case inv != "" && strings.EqualFold(x.Hdr.Name, inv):
				d.NomiMDNS = aggiungiUnico(d.NomiMDNS, pulisci(strings.TrimSuffix(strings.ToLower(x.Ptr), "."), 120), maxNomiMDNS)
			case tipoServizio(x.Hdr.Name) != "":
				d.TipiMDNS = aggiungiUnico(d.TipiMDNS, tipoServizio(x.Hdr.Name), maxTipiMDNS)
				istanza(x.Ptr)
			}
		case *dns.SRV:
			if i := istanza(x.Hdr.Name); i != nil {
				i.Target = pulisci(strings.TrimSuffix(strings.ToLower(x.Target), "."), 120)
				i.Porta = int(x.Port)
				if strings.HasSuffix(i.Target, ".local") {
					d.NomiMDNS = aggiungiUnico(d.NomiMDNS, i.Target, maxNomiMDNS)
				}
			}
		case *dns.TXT:
			if i := istanza(x.Hdr.Name); i != nil {
				for _, t := range x.Txt {
					if t = pulisci(t, 100); t != "" {
						i.TXT = aggiungiUnico(i.TXT, t, maxTXT)
					}
				}
			}
		case *dns.A:
			if ip, ok := netip.AddrFromSlice(x.A); ok && ip.Unmap() == d.IP {
				n := strings.TrimSuffix(strings.ToLower(x.Hdr.Name), ".")
				if strings.HasSuffix(n, ".local") {
					d.NomiMDNS = aggiungiUnico(d.NomiMDNS, pulisci(n, 120), maxNomiMDNS)
				}
			}
		}
	}
	return true
}
