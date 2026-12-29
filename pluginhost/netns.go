package pluginhost

import (
	"net/netip"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// indirizzoAmmessoNetns dice se un IP può entrare nel set nft del netns-ambito.
// Esclude ciò che netguard blocca SEMPRE, a prescindere dall'ambito del team:
// endpoint di metadata cloud, link-local e — con blocco stretto attivo — reti
// private/loopback. Serve sia alla pre-risoluzione dei nomi esatti al setup, sia
// al forwarder DNS a runtime: un nome in ambito controllato dall'attaccante non
// deve poter immettere nel set un IP altrimenti vietato (SSRF-via-nome col
// rebinding). È puro (nessun privilegio) e quindi testabile su macOS.
func indirizzoAmmessoNetns(ip netip.Addr) bool {
	return netguard.Verifica(ip) == nil
}

// Namespace di rete per esecuzione di plugin (docs/DESIGN-SANDBOX-RETE.md).
//
// L'obiettivo è dare a ogni plugin un network namespace la cui unica uscita sia
// controllata, così il confinamento di rete smette di essere cooperativo. Il
// disegno approvato è l'ibrido (d) costruito su (c):
//
//   - plugin NON-raw: netns con solo loopback (lo UP), nessuna rotta verso
//     l'esterno; l'unica uscita è il proxy netguard dell'esecuzione, fatto
//     ascoltare DENTRO il netns del plugin (modalità NetnsProxy);
//   - scanner raw (nmap-scan, lan-discovery, ...): netns con connettività reale
//     ma con regole nft che consentono solo gli ambiti autorizzati del team,
//     per preservare UDP/raw verso i bersagli (modalità NetnsAmbito).
//
// Questo file contiene SOLO logica pura (niente syscall, niente privilegi):
// compila e si testa su macOS. La parte privilegiata e Linux-specifica sta in
// netns_linux.go; netns_other.go fornisce gli stub no-op per le altre
// piattaforme. Tutto è dietro il flag PLUGIN_NETNS (sandbox.go,
// NetnsGlobaleAttivo), DEFAULT OFF: a flag spento il valore risolto è sempre
// NetnsOff e il percorso di esecuzione resta identico a oggi.
//
// NOTA sull'uovo e la gallina. La modalità dipende da Manifest.RawNetwork, noto
// solo dopo l'handshake; il netns va invece deciso prima della Start del
// processo. Il caricamento che legge il manifest (il "load-probe") gira perciò
// con NetnsOff — in quella finestra non viene eseguita alcuna logica di rete del
// plugin, serve solo a conoscere il manifest — mentre le esecuzioni reali usano
// il runner i cui Limits portano la modalità risolta da RisolviNetnsMode.

// NetnsMode è la modalità di confinamento di rete di una singola esecuzione.
// Lo zero-value è NetnsOff: identico al comportamento storico (netns condiviso
// con il container dell'host).
type NetnsMode int

const (
	// NetnsOff: nessun netns dedicato. Il plugin condivide la rete del
	// container, come da sempre. È il default a flag spento.
	NetnsOff NetnsMode = iota
	// NetnsProxy: netns loopback-only la cui unica uscita è il proxy netguard
	// dell'esecuzione, in ascolto dentro il netns. Per i plugin non-raw
	// (ramo c del disegno).
	NetnsProxy
	// NetnsAmbito: netns con connettività reale (veth + NAT) ristretta dalle
	// regole nft, che consentono SOLO gli IP/reti degli ambiti autorizzati del
	// team dell'esecuzione (ramo d del disegno). Per gli scanner raw
	// (nmap-scan, lan-discovery, ...): preserva UDP/raw verso i bersagli in
	// ambito e droppa tutto il resto. La traduzione ambito→elementi nft è pura
	// (TraduciAmbitoNft, generaRulesetNft, testabili su macOS); l'applicazione
	// privilegiata è in netns_linux.go.
	NetnsAmbito
)

// String rende leggibile la modalità, anche nei log e nell'ambiente passato al
// trampolino.
func (m NetnsMode) String() string {
	switch m {
	case NetnsProxy:
		return "proxy"
	case NetnsAmbito:
		return "ambito"
	default:
		return "off"
	}
}

// Override per-plugin ammessi (concessione amministrativa legata al checksum
// del binario, come le capability): vuoto = automatico.
const (
	// NetnsOverrideProxy forza il ramo proxy anche per uno scanner raw
	// (perde UDP/raw, massimo confinamento).
	NetnsOverrideProxy = "proxy"
	// NetnsOverrideAmbito forza il ramo nft-per-ambito.
	NetnsOverrideAmbito = "ambito"
)

// RisolviNetnsMode decide la modalità di rete di un plugin a partire da:
//
//   - globaleOn: PLUGIN_NETNS attivo (NetnsGlobaleAttivo);
//   - m: il manifest del plugin (serve Manifest.RawNetwork);
//   - override: la concessione per-plugin ("" = automatico, "proxy", "ambito").
//
// Regole (tabella di verità testata su macOS, senza privilegi):
//
//   - flag spento            → NetnsOff (comportamento attuale);
//   - plugin non-raw         → NetnsProxy (uscita solo proxy);
//   - plugin raw, override    "proxy"  → NetnsProxy (forza proxy);
//   - plugin raw, altrimenti  → NetnsAmbito (default per gli scanner raw).
//
// È pura: nessun accesso all'ambiente, così il chiamante decide quando leggere
// il flag.
func RisolviNetnsMode(globaleOn bool, m plugincontract.Manifest, override string) NetnsMode {
	if !globaleOn {
		return NetnsOff
	}
	if !m.RawNetwork {
		return NetnsProxy
	}
	switch normalizzaOverride(override) {
	case NetnsOverrideProxy:
		return NetnsProxy
	default:
		return NetnsAmbito
	}
}

// normalizzaOverride porta l'override alla forma canonica in minuscolo.
func normalizzaOverride(s string) string {
	switch s {
	case NetnsOverrideProxy:
		return NetnsOverrideProxy
	case NetnsOverrideAmbito:
		return NetnsOverrideAmbito
	}
	// confronto tollerante maiuscole/spazi
	t := ""
	for _, r := range s {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		t += string(r)
	}
	switch t {
	case NetnsOverrideProxy:
		return NetnsOverrideProxy
	case NetnsOverrideAmbito:
		return NetnsOverrideAmbito
	}
	return ""
}
