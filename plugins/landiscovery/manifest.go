package main

import (
	"encoding/json"
	"regexp"
	"time"

	"go-va-continous-scanner/plugincontract"
)

type config struct {
	// Targets sono IP, reti IPv4 (al massimo /22) o hostname. Vuoto = dalla
	// porta host.
	Targets  []string `json:"targets"`
	HostPath string   `json:"host_path"`
	// Probes sceglie le sonde attive: nbns, mdns, ssdp, wsd. Vuoto = tutte.
	Probes []string `json:"probes"`
	// UPnPDescrizione scarica il descrittore XML indicato da SSDP. Default true.
	UPnPDescrizione *bool `json:"upnp_description"`
	// Passivo attiva l'ascolto delle query LLMNR, NBT-NS e mDNS.
	Passivo bool `json:"passive"`
	// ProtocolliPassivi: llmnr, nbns, mdns. Vuoto = tutti e tre.
	ProtocolliPassivi []string `json:"passive_protocols"`
	// SecondiPassivi e' la durata dell'ascolto. Default 60, da 5 a 900.
	SecondiPassivi int `json:"passive_seconds"`
	// Interfaccia per l'ascolto multicast; vuoto = quella di default.
	Interfaccia string `json:"interface"`
	// Rate e' il tetto di datagrammi al secondo. Default 100, massimo 1000.
	Rate int `json:"rate"`
	// Ritentativi per gli host che non rispondono. Default 1, massimo 3.
	Ritentativi *int `json:"retries"`
	// TimeoutMs e' l'attesa delle risposte dopo l'ultimo invio. Default
	// 2000, massimo 10000.
	TimeoutMs int `json:"timeout_ms"`
}

const (
	maxTargets     = 64
	maxHost        = 1024
	prefissoMinimo = 22

	rateDefault      = 100
	rateMassimo      = 1000
	timeoutDefault   = 2 * time.Second
	timeoutMassimo   = 10 * time.Second
	ritentiDefault   = 1
	maxRitentativi   = 3
	passivoDefault   = 60
	passivoMinimo    = 5
	passivoMassimo   = 900
	maxDatagramma    = 9000
	maxRispostePerIP = 16

	kind = "lan-service"
)

var (
	sondeNote    = []string{"nbns", "mdns", "ssdp", "wsd"}
	passiviNoti  = []string{"llmnr", "nbns", "mdns"}
	hostValido   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	ifaceValida  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,31}$`)
	capabilityNB = "CAP_NET_BIND_SERVICE"
)

type lanDiscovery struct{}

func (lanDiscovery) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "lan-discovery",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Scopre i dispositivi del segmento L2 con NBNS NBSTAT, mDNS/DNS-SD, SSDP con descrittore UPnP e WS-Discovery in unicast; con passive ascolta (senza mai rispondere) le query LLMNR, NBT-NS e mDNS. Uscite devices, hosts, services. Finding lan-service.",
		// La porta 137 per l'ascolto NBT-NS: solo se l'amministratore la
		// concede a questo plugin. Senza, il resto funziona.
		Capabilities: []string{capabilityNB},
		// net:private (e net:public, i bersagli li sceglie la config): sonde
		// NBNS, mDNS, SSDP e WS-Discovery; intrusive: le manda a reti fino a /22
		// e può ascoltare le query del segmento.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
		// RawNetwork: le sonde UDP partono da un socket aperto con
		// net.ListenUDP, verso ogni indirizzo della rete (sonde.go, giroUDP),
		// non dal Dialer di netguard: gli ambiti autorizzati non le vedono,
		// resta il controllo preventivo dei bersagli.
		RawNetwork: true,
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "targets":{"type":"array","title":"Bersagli","items":{"type":"string"},"maxItems":64,"description":"IP, reti IPv4 fino a /22 (1024 indirizzi in tutto) o hostname. Vuoto = presi dal nodo a monte"},
    "host_path":{"type":"string","title":"Host dal dato","description":"Campo da cui leggere l'host se in ingresso arriva un oggetto o una lista di oggetti, es. ip"},
    "probes":{"type":"array","title":"Sonde attive","items":{"type":"string","enum":["nbns","mdns","ssdp","wsd"]},"uniqueItems":true,"description":"Vuoto = tutte"},
    "upnp_description":{"type":"boolean","title":"Scarica il descrittore UPnP","default":true,"description":"Solo dall'IP che ha risposto a SSDP, al massimo 256 KiB"},
    "passive":{"type":"boolean","title":"Ascolto passivo","default":false,"description":"Ascolta le query LLMNR, NBT-NS e mDNS degli host in scope. Non risponde mai"},
    "passive_protocols":{"type":"array","title":"Protocolli ascoltati","items":{"type":"string","enum":["llmnr","nbns","mdns"]},"uniqueItems":true,"description":"Vuoto = tutti. nbns (porta 137) richiede la capability CAP_NET_BIND_SERVICE concessa al plugin"},
    "passive_seconds":{"type":"integer","title":"Durata dell'ascolto (s)","default":60,"minimum":5,"maximum":900},
    "interface":{"type":"string","title":"Interfaccia","description":"Interfaccia per l'ascolto multicast, es. eth0. Vuoto = quella di default"},
    "rate":{"type":"integer","title":"Datagrammi al secondo","default":100,"minimum":1,"maximum":1000},
    "retries":{"type":"integer","title":"Ritentativi","default":1,"minimum":0,"maximum":3},
    "timeout_ms":{"type":"integer","title":"Attesa delle risposte (ms)","default":2000,"minimum":100,"maximum":10000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "host", Type: plugincontract.TypeAny, Description: "Bersagli: un IP, una rete, un hostname, una lista, oggetti con host_path o il result di port-scan"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "landiscovery", Description: "Conteggi per sonda, esito dell'ascolto passivo, avvisi"},
			{Name: "devices", Type: plugincontract.TypeAny, Description: "Un oggetto per dispositivo che ha risposto: ip, tipo stimato, nome NetBIOS, MAC, servizi mDNS, modello UPnP, tipi WS-Discovery"},
			{Name: "hosts", Type: plugincontract.TypeAny, Description: "Gli IP (o gli hostname indicati) che hanno risposto, come lista di stringhe per split"},
			{Name: "services", Type: plugincontract.TypeAny, Description: "Una riga per servizio (host, port, protocol, service, product, version), nella forma di banner-grab"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding lan-service. Assente se nessuno ha risposto o se l'ascolto chiesto non e' partito"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"host", "type", "name", "protocols", "model"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Inventario del segmento dell'ufficio",
				Description: "Le quattro sonde unicast su una /24: nella tabella una riga per dispositivo con il tipo stimato (stampante, telecamera, router, computer), il nome NetBIOS e il modello UPnP. I router UPnP IGD diventano finding; risk-score li ordina e notify li consegna.",
				Config:      json.RawMessage(`{"targets":["192.168.10.0/24"]}`),
				Chain:       []string{"lan-discovery", "risk-score", "notify"},
			},
			{
				Title:       "Stampanti trovate e poi controllate",
				Description: "devices elenca i dispositivi; list-ops (where type equals printer) tiene le stampanti e split le manda uno alla volta a printer-bmc-audit, che legge IPP e la porta raw senza login.",
				Config:      json.RawMessage(`{"targets":["10.0.20.0/23"],"probes":["mdns","ssdp","wsd"],"rate":50}`),
				Chain:       []string{"lan-discovery", "list-ops", "split", "printer-bmc-audit"},
			},
			{
				Title:       "Chi emette LLMNR e NBT-NS",
				Description: "Ascolto passivo di due minuti sulla rete degli utenti: gli host che risolvono nomi con LLMNR o NBT-NS (avvelenabili da Responder) diventano finding medium; finding-correlate li unisce a smb-audit (firma SMB non obbligatoria) per il rischio di NTLM relay. L'ascolto della 137 vuole CAP_NET_BIND_SERVICE concessa al plugin.",
				Config:      json.RawMessage(`{"targets":["10.1.0.0/22"],"probes":["nbns"],"passive":true,"passive_seconds":120}`),
				Chain:       []string{"lan-discovery", "finding-correlate", "notify"},
			},
			{
				Title:       "Servizi del segmento verso le CVE",
				Description: "L'uscita services porta i server UPnP (es. MiniUPnPd 2.1) e i servizi DNS-SD nella forma di banner-grab: cve-lookup cerca le CVE dei prodotti con versione e kev-check segnala quelle sfruttate.",
				Config:      json.RawMessage(`{"targets":["192.168.1.0/24"],"probes":["ssdp","mdns"],"upnp_description":true}`),
				Chain:       []string{"lan-discovery", "cve-lookup", "kev-check"},
			},
		},
	}
}
