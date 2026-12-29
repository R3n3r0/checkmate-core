package policy

import (
	"fmt"
	"net/netip"
	"strings"
)

// Un modello di host descrive un insieme di destinazioni: un nome esatto,
// i sottodomini di un dominio (*.example.com, non il dominio stesso), un
// indirizzo, una rete o, se le opzioni lo ammettono, "*". Il confronto è sul
// testo, senza DNS: un nome non autorizza gli indirizzi in cui si risolve, e
// un indirizzo non autorizza i nomi che vi puntano, perché il DNS lo
// controlla chi scrive il workflow (o il banner che convince il modello).
//
// Le letture di prima sono due, e restano due:
//
//   - quella dei legami segreto-host (plugins/segreti, OpzioniSegreti):
//     permissiva sul testo, perché lo scrive l'operatore;
//   - quella del perimetro dell'agente (OpzioniPerimetro): ogni voce deve
//     essere un nome, un indirizzo o una rete validi, e le reti troppo
//     ampie o con indirizzi link-local, multicast o non specificati sono un
//     errore.

// Opzioni decide come ParseModello legge un modello.
type Opzioni struct {
	// Tutti ammette "*", qualunque host. Senza, "*" è un errore.
	Tutti bool
	// Rigoroso è la lettura del perimetro dell'agente:
	//   - si tolgono gli spazi intorno;
	//   - un indirizzo (anche fra []) si legge come tale, senza il prefisso
	//     IPv4-mapped, e si confronta come indirizzo: ::ffff:10.0.0.1 e
	//     10.0.0.1 sono lo stesso;
	//   - nomi e domini devono essere hostname validi (NomeDNS, al massimo
	//     253 caratteri; *.dominio vuole almeno un punto, o localhost);
	//   - le reti si riducono all'indirizzo di rete (10.0.0.1/8 è 10.0.0.0/8);
	//   - indirizzi e reti link-local, multicast o non specificati sono un
	//     errore, e Corrisponde non li ammette mai.
	// Senza, è la lettura dei legami segreto-host: tutto ciò che non è "*",
	// *.dominio o una rete è un nome, confrontato come testo dopo
	// NormalizzaHost (anche un indirizzo), e una rete vale per qualunque
	// ampiezza.
	Rigoroso bool
	// MinBitsV4 e MinBitsV6 sono i bit minimi di una rete: una rete più
	// ampia è un errore. Zero, nessun limite.
	MinBitsV4, MinBitsV6 int
}

var (
	// OpzioniSegreti sono quelle dei legami di PLUGIN_SECRET_HOSTS.
	OpzioniSegreti = Opzioni{Tutti: true}
	// OpzioniPerimetro sono quelle dei targets dell'agente: lo stesso tetto
	// di nmap-scan (65536 indirizzi), che rifiuta soprattutto 0.0.0.0/0.
	OpzioniPerimetro = Opzioni{Rigoroso: true, MinBitsV4: 16, MinBitsV6: 112}
)

// TipoModello è la forma di un modello.
type TipoModello int

const (
	// ModelloNome è un nome esatto (senza Rigoroso, anche un indirizzo).
	ModelloNome TipoModello = iota + 1
	// ModelloSottodomini è *.dominio: i sottodomini, non il dominio.
	ModelloSottodomini
	// ModelloIndirizzo è un indirizzo IP (solo con Rigoroso).
	ModelloIndirizzo
	// ModelloRete è una rete CIDR.
	ModelloRete
	// ModelloTutti è "*".
	ModelloTutti
)

// Modello è un modello di host già analizzato.
type Modello struct {
	Tipo TipoModello
	// Nome è il nome per ModelloNome, il dominio senza "*." per
	// ModelloSottodomini.
	Nome      string
	Indirizzo netip.Addr
	Rete      netip.Prefix

	rigoroso bool
}

// ParseModello analizza un modello di host secondo le opzioni. Gli errori
// non hanno prefisso: chi chiama aggiunge da dove viene la voce.
func ParseModello(s string, o Opzioni) (Modello, error) {
	if o.Rigoroso {
		return parseRigoroso(s, o)
	}
	return parseTestuale(s, o)
}

// parseTestuale è la lettura dei legami segreto-host.
func parseTestuale(s string, o Opzioni) (Modello, error) {
	m := strings.ToLower(strings.TrimSuffix(s, "."))
	switch {
	case m == "":
		return Modello{}, fmt.Errorf("modello vuoto")
	case m == "*":
		if !o.Tutti {
			return Modello{}, fmt.Errorf("il modello * non è ammesso")
		}
		return Modello{Tipo: ModelloTutti}, nil
	case strings.HasPrefix(m, "*."):
		return Modello{Tipo: ModelloSottodomini, Nome: m[2:]}, nil
	case strings.Contains(m, "/"):
		rete, err := netip.ParsePrefix(m)
		if err != nil {
			return Modello{}, fmt.Errorf("%q non è una rete valida (es. 203.0.113.0/24)", s)
		}
		if err := controllaAmpiezza(rete, o); err != nil {
			return Modello{}, err
		}
		return Modello{Tipo: ModelloRete, Rete: rete}, nil
	}
	nome := NormalizzaHost(m)
	if nome == "" {
		return Modello{}, fmt.Errorf("%q non è un host", s)
	}
	return Modello{Tipo: ModelloNome, Nome: nome}, nil
}

// parseRigoroso è la lettura del perimetro dell'agente.
func parseRigoroso(s string, o Opzioni) (Modello, error) {
	v := strings.TrimSpace(s)
	if v == "" {
		return Modello{}, fmt.Errorf("modello vuoto")
	}
	if v == "*" && o.Tutti {
		return Modello{Tipo: ModelloTutti, rigoroso: true}, nil
	}
	if strings.Contains(v, "/") {
		pref, err := netip.ParsePrefix(v)
		if err != nil {
			return Modello{}, fmt.Errorf("%q non è una rete valida (es. 203.0.113.0/24)", v)
		}
		pref = pref.Masked()
		if err := controllaAmpiezza(pref, o); err != nil {
			return Modello{}, err
		}
		if ReteVietata(pref) {
			return Modello{}, fmt.Errorf("la rete %s contiene indirizzi link-local, multicast o non specificati", pref)
		}
		return Modello{Tipo: ModelloRete, Rete: pref, rigoroso: true}, nil
	}
	if a, err := netip.ParseAddr(strings.Trim(v, "[]")); err == nil {
		a = a.Unmap()
		if IndirizzoVietato(a) {
			return Modello{}, fmt.Errorf("l'indirizzo %s è link-local, multicast o non specificato", a)
		}
		return Modello{Tipo: ModelloIndirizzo, Indirizzo: a, rigoroso: true}, nil
	}
	nome := strings.TrimSuffix(strings.ToLower(v), ".")
	if dominio, ok := strings.CutPrefix(nome, "*."); ok {
		if !nomeDNS.MatchString(dominio) || !strings.Contains(dominio, ".") && dominio != "localhost" {
			return Modello{}, fmt.Errorf("%q non è un dominio valido", v)
		}
		return Modello{Tipo: ModelloSottodomini, Nome: dominio, rigoroso: true}, nil
	}
	if len(nome) > 253 || !nomeDNS.MatchString(nome) {
		return Modello{}, fmt.Errorf("%q non è un host, un dominio, un IP o una rete validi", v)
	}
	return Modello{Tipo: ModelloNome, Nome: nome, rigoroso: true}, nil
}

// controllaAmpiezza rifiuta le reti più ampie dei bit minimi.
func controllaAmpiezza(p netip.Prefix, o Opzioni) error {
	if p.Addr().Is4() && p.Bits() < o.MinBitsV4 || p.Addr().Is6() && p.Bits() < o.MinBitsV6 {
		return fmt.Errorf("la rete %s è troppo ampia (al massimo /%d in IPv4, /%d in IPv6)", p, o.MinBitsV4, o.MinBitsV6)
	}
	return nil
}
