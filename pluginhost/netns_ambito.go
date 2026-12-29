package pluginhost

import (
	"go-va-continous-scanner/services/policy"
	"net"
	"net/netip"
	"sort"
)

// ----------------------------------------------------------------------------
// Traduzione degli ambiti del team → elementi/regole nft (modalità NetnsAmbito).
//
// Logica PURA: niente syscall, niente privilegi, niente nft reale. Compila e si
// testa su macOS. L'applicazione privilegiata (il comando nft nel netns del
// plugin) sta in netns_linux.go e consuma ciò che qui viene prodotto.
//
// La semantica degli ambiti è la stessa di netguard/policy e NON viene
// duplicata: le voci si leggono con policy.ParseModello(..., OpzioniPerimetro),
// gli stessi modelli con cui netguard confronta gli host (plugins/netguard
// ambito.go). Qui i modelli si proiettano su IP/reti, perché nft lavora su IP.
// ----------------------------------------------------------------------------

// RegoleNft è la proiezione di un ambito su ciò che nft sa consentire: indirizzi
// e reti IPv4/IPv6. Gli IPv4-mapped sono ridotti a IPv4 (Unmap), coerenti con
// netguard (hostDellIndirizzo/Modello.Corrisponde). Wildcard (*.dominio) non è
// pre-risolvibile: la gestisce il forwarder DNS a runtime (netns_linux.go),
// aggiungendo al set gli IP effettivamente risolti e in ambito. Scartate sono
// le voci non traducibili in un elemento statico del set (nomi non risolti, "*").
type RegoleNft struct {
	V4       []netip.Addr   // indirizzi IPv4 consentiti (IP letterali + nomi risolti al setup)
	V6       []netip.Addr   // indirizzi IPv6 consentiti
	Reti4    []netip.Prefix // reti IPv4 consentite
	Reti6    []netip.Prefix // reti IPv6 consentite
	Wildcard []string       // *.dominio, delegati al forwarder DNS
	Scartate []string       // voci non proiettabili su un elemento statico
}

// Vuote dice se non c'è nessun elemento statico né wildcard: con un ambito in
// "applica" significa un netns che non raggiunge nulla (default-deny puro).
func (r RegoleNft) Vuote() bool {
	return len(r.V4) == 0 && len(r.V6) == 0 && len(r.Reti4) == 0 && len(r.Reti6) == 0 && len(r.Wildcard) == 0
}

// modelliAmbito legge le voci di un ambito come modelli della policy, con le
// stesse opzioni del perimetro (OpzioniPerimetro). Le voci arrivano già
// normalizzate da Ambito.Voci(): qui si ri-analizzano per ottenere i
// policy.Modello che TraduciAmbitoNft proietta su IP. Una voce che non si
// legge (non dovrebbe, è già passata da NuovoAmbito) finisce fra le scartate
// del chiamante.
func modelliAmbito(voci []string) []policy.Modello {
	out := make([]policy.Modello, 0, len(voci))
	for _, v := range voci {
		m, err := policy.ParseModello(v, policy.OpzioniPerimetro)
		if err != nil {
			continue
		}
		out = append(out, m)
	}
	return out
}

// TraduciAmbitoNft proietta i modelli di un ambito sugli elementi che nft sa
// consentire. resolve risolve un nome esatto in indirizzi (iniettabile: nei
// test un fake, a runtime il resolver del container); se resolve è nil i nomi
// esatti finiscono fra le wildcard-equivalenti (delegati al forwarder DNS) e
// non si risolve nulla al setup.
//
//   - IP letterale            → elemento del set (v4/v6), IPv4-mapped ridotto a v4;
//   - rete CIDR               → elemento-rete del set (v4/v6);
//   - nome esatto             → resolve(nome): gli IP vanno nel set; se non
//     risolve o resolve è nil, va fra le Scartate
//     (nessun IP statico) — il forwarder DNS potrà
//     comunque ammetterlo a runtime;
//   - *.dominio (sottodomini) → Wildcard (non pre-risolvibile);
//   - "*"                     → Scartate (il perimetro non lo ammette comunque).
//
// Gli indirizzi e le reti sono deduplicati e ordinati, così il ruleset generato
// è deterministico (testabile).
func TraduciAmbitoNft(modelli []policy.Modello, resolve func(string) ([]net.IP, error)) RegoleNft {
	var r RegoleNft
	visti := map[string]bool{}
	aggiungiAddr := func(a netip.Addr) {
		a = a.Unmap().WithZone("")
		if !a.IsValid() {
			return
		}
		k := a.String()
		if visti[k] {
			return
		}
		visti[k] = true
		if a.Is4() {
			r.V4 = append(r.V4, a)
		} else {
			r.V6 = append(r.V6, a)
		}
	}
	for _, m := range modelli {
		switch m.Tipo {
		case policy.ModelloIndirizzo:
			aggiungiAddr(m.Indirizzo)
		case policy.ModelloRete:
			p := m.Rete.Masked()
			if p.Addr().Is4() {
				r.Reti4 = append(r.Reti4, p)
			} else {
				r.Reti6 = append(r.Reti6, p)
			}
		case policy.ModelloSottodomini:
			r.Wildcard = append(r.Wildcard, "*."+m.Nome)
		case policy.ModelloNome:
			if resolve == nil {
				r.Scartate = append(r.Scartate, m.Nome)
				continue
			}
			ips, err := resolve(m.Nome)
			if err != nil || len(ips) == 0 {
				r.Scartate = append(r.Scartate, m.Nome)
				continue
			}
			ne := 0
			for _, ip := range ips {
				if a, ok := netip.AddrFromSlice(ip); ok {
					aggiungiAddr(a)
					ne++
				}
			}
			if ne == 0 {
				r.Scartate = append(r.Scartate, m.Nome)
			}
		default: // ModelloTutti o ignoti
			if s := m.String(); s != "" {
				r.Scartate = append(r.Scartate, s)
			}
		}
	}
	ordinaAddr(r.V4)
	ordinaAddr(r.V6)
	ordinaReti(r.Reti4)
	ordinaReti(r.Reti6)
	sort.Strings(r.Wildcard)
	sort.Strings(r.Scartate)
	return r
}

func ordinaAddr(s []netip.Addr) {
	sort.Slice(s, func(i, j int) bool { return s[i].Less(s[j]) })
}

func ordinaReti(s []netip.Prefix) {
	sort.Slice(s, func(i, j int) bool {
		if s[i].Addr() == s[j].Addr() {
			return s[i].Bits() < s[j].Bits()
		}
		return s[i].Addr().Less(s[j].Addr())
	})
}
