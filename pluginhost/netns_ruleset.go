package pluginhost

import (
	"fmt"
	"net/netip"
	"strings"
)

// elementiSet unisce indirizzi e reti in una lista di elementi per un set nft
// (gli indirizzi come /32 o /128 impliciti, le reti come CIDR).
func elementiSet(addr []netip.Addr, reti []netip.Prefix) []string {
	out := make([]string, 0, len(addr)+len(reti))
	for _, a := range addr {
		out = append(out, a.String())
	}
	for _, p := range reti {
		out = append(out, p.String())
	}
	return out
}

// generaRulesetNft costruisce lo script nft della catena di output del netns del
// plugin (modalità NetnsAmbito). È PURO (solo testo), così è testabile su macOS.
//
//   - tab è il nome della tabella per-esecuzione (es. "checkmate_ab12cd34"), così
//     il teardown è mirato e un eventuale sweep può rimuovere residui orfani;
//   - applica: in "applica" la policy della catena è DROP e passano solo il
//     loopback (dov'è il forwarder DNS), il traffico di ritorno e i set
//     dell'ambito; altrimenti (nessun ambito, o "registra") la policy è ACCEPT —
//     il netns isola ma non restringe, come il comportamento di sempre quando
//     non c'è enforcement.
//
// Il DNS esce verso il forwarder in ascolto su 127.0.0.1:53 dentro il netns
// (netns_linux.go), coperto da "oif lo accept": è l'unica via di risoluzione,
// filtra per ambito e popola il set (mitigazione DNS-rebinding). Lo script è
// idempotente: crea-e-cancella la tabella prima di ridefinirla, così nft -f
// sostituisce atomicamente l'intero stato a ogni esecuzione. I set hanno flag
// interval,timeout: gli elementi statici (qui) non scadono, quelli aggiunti a
// runtime dal forwarder DNS scadono.
func generaRulesetNft(tab string, applica bool, r RegoleNft) string {
	var b strings.Builder
	// Assicura l'esistenza della tabella e poi la cancella, per una
	// ridefinizione atomica anche alla prima applicazione.
	fmt.Fprintf(&b, "table inet %s\n", tab)
	fmt.Fprintf(&b, "delete table inet %s\n", tab)
	fmt.Fprintf(&b, "table inet %s {\n", tab)

	el4 := elementiSet(r.V4, r.Reti4)
	el6 := elementiSet(r.V6, r.Reti6)
	fmt.Fprintf(&b, "\tset consentiti_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval,timeout\n")
	if len(el4) > 0 {
		fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(el4, ", "))
	}
	b.WriteString("\t}\n")
	fmt.Fprintf(&b, "\tset consentiti_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval,timeout\n")
	if len(el6) > 0 {
		fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(el6, ", "))
	}
	b.WriteString("\t}\n")

	policyCatena := "accept"
	if applica {
		policyCatena = "drop"
	}
	fmt.Fprintf(&b, "\tchain output {\n\t\ttype filter hook output priority 0; policy %s;\n", policyCatena)
	b.WriteString("\t\toif \"lo\" accept\n")
	b.WriteString("\t\tct state established,related accept\n")
	if applica {
		// Solo gli ambiti autorizzati: preserva SYN/UDP/raw verso i bersagli in
		// ambito (il plugin con CAP_NET_RAW li apre da sé), droppa il resto.
		b.WriteString("\t\tip daddr @consentiti_v4 accept\n")
		b.WriteString("\t\tip6 daddr @consentiti_v6 accept\n")
	}
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String()
}

// nomeElementoSet rende un indirizzo nella forma con cui il forwarder DNS lo
// aggiunge al set a runtime con un timeout (netns_linux.go): "IP timeout <ttl>".
func nomeElementoSet(a netip.Addr, ttl string) string {
	return fmt.Sprintf("%s timeout %s", a.Unmap().WithZone("").String(), ttl)
}
