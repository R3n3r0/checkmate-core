//go:build linux

package pluginhost

import (
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugins/netguard"
	"net"
	"net/netip"
	"os"
	"strings"
)

// applicaAmbito (ri)configura le regole nft del netns del plugin per
// un'esecuzione: traduce l'ambito del team in elementi del set e sostituisce il
// ruleset in modo atomico. Ritorna la funzione che a fine esecuzione ripristina
// il default-deny vuoto (nessuna uscita fino alla prossima Execute). (nil, nil)
// se l'handle non è in modalità ambito.
//
//   - ambito nil (nessun team) o in "registra"  → policy ACCEPT: il netns isola
//     ma non restringe (come oggi senza enforcement);
//   - ambito in "applica"                        → policy DROP + solo gli IP/reti
//     dell'ambito; i nomi esatti si risolvono qui (al setup) e popolano il set,
//     il forwarder DNS aggiunge poi gli IP risolti a runtime (rebinding).
func (h *netnsHandle) applicaAmbito(a *netguard.Ambito) (func(), error) {
	if h == nil || h.mode != NetnsAmbito {
		return nil, nil
	}
	applica := a != nil && !a.Registra()
	var regole RegoleNft
	if a != nil {
		regole = TraduciAmbitoNft(modelliAmbito(a.Voci()), risolviAmmessi)
		if len(regole.Scartate) > 0 {
			logger.LogInfo(fmt.Sprintf("netns-ambito: voci non pre-risolte in un IP (gestite dal forwarder DNS se in ambito): %s", strings.Join(regole.Scartate, ", ")))
		}
	}
	h.ambito.Store(a)
	if err := h.applicaRulesetNetns(h.pid, generaRulesetNft(h.tabella, applica, regole)); err != nil {
		h.ambito.Store(nil)
		return nil, fmt.Errorf("applicazione nft dell'ambito nel netns del plugin: %w", err)
	}
	ripristina := func() {
		h.ambito.Store(nil)
		// Richiude il netns (default-deny vuoto) finché non arriva l'ambito
		// della prossima esecuzione. Best-effort: un errore qui non deve
		// propagarsi all'esito del nodo, si logga soltanto.
		if err := h.applicaRulesetNetns(h.pid, generaRulesetNft(h.tabella, true, RegoleNft{})); err != nil {
			logger.LogInfo(fmt.Sprintf("netns-ambito: ripristino del default-deny fallito: %v", err))
		}
	}
	return ripristina, nil
}

// aggiungiElementoSet aggiunge a runtime un IP risolto dal forwarder DNS al set
// nft corrispondente, con un timeout breve: così l'IP ammesso è esattamente
// quello consegnato allo strumento (niente finestra di rebinding) e l'elemento
// scade da solo. Best-effort: un errore non deve fermare la risposta DNS.
func (h *netnsHandle) aggiungiElementoSet(ip netip.Addr) {
	ip = ip.Unmap().WithZone("")
	// Un nome in ambito controllato dall'attaccante potrebbe risolvere verso un
	// endpoint di metadata cloud, un link-local o (con blocco stretto) una rete
	// privata: netguard li rifiuta SEMPRE, a prescindere dall'ambito, e il set
	// nft non deve riaprirli. Filtra con lo stesso predicato di netguard prima
	// di inserire (chiude il bypass SSRF-via-nome del rebinding).
	if !indirizzoAmmessoNetns(ip) {
		return
	}
	set := "consentiti_v4"
	if ip.Is6() {
		set = "consentiti_v6"
	}
	elem := fmt.Sprintf("{ %s }", nomeElementoSet(ip, dnsSetTTL))
	_ = h.nftNetns(h.pid, "add", "element", "inet", h.tabella, set, elem)
}

// dnsSetTTL è quanto un IP risolto dal forwarder resta nel set nft.
const dnsSetTTL = "90s"

// risolviAmmessi risolve un nome esatto al setup dell'ambito e scarta gli IP
// che netguard blocca sempre (metadata cloud, link-local e, con blocco stretto,
// reti private): un nome in ambito non deve poter immettere nel set nft un IP
// altrimenti vietato. Stessa difesa di aggiungiElementoSet, sul percorso di
// pre-risoluzione.
func risolviAmmessi(nome string) ([]net.IP, error) {
	ips, err := net.LookupIP(nome)
	if err != nil {
		return nil, err
	}
	ammessi := ips[:0]
	for _, ip := range ips {
		a, ok := netip.AddrFromSlice(ip)
		if !ok || !indirizzoAmmessoNetns(a) {
			continue
		}
		ammessi = append(ammessi, ip)
	}
	return ammessi, nil
}

// masqueradeNft è il ruleset del NAT lato container per la sottorete della veth.
func masqueradeNft(tab string, sub netip.Prefix) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table ip %s\n", tab)
	fmt.Fprintf(&b, "delete table ip %s\n", tab)
	fmt.Fprintf(&b, "table ip %s {\n", tab)
	b.WriteString("\tchain postrouting {\n\t\ttype nat hook postrouting priority 100; policy accept;\n")
	fmt.Fprintf(&b, "\t\tip saddr %s masquerade\n", sub.String())
	b.WriteString("\t}\n}\n")
	return b.String()
}

// abilitaInoltroIP accende l'inoltro IPv4 nel netns del container (serve al NAT).
// Best-effort: spesso è già acceso o il sysctl è di sola lettura; in tal caso il
// NAT non funziona e il plugin non raggiunge i bersagli, ma non si blocca l'host.
func abilitaInoltroIP() {
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
		logger.LogInfo(fmt.Sprintf("netns-ambito: impossibile abilitare net.ipv4.ip_forward (%v): il NAT potrebbe non funzionare", err))
	}
}
