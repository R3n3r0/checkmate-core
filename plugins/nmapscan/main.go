// nmapscan esegue nmap e ne interpreta l'XML: oltre alle porte aperte porta nel
// flow il servizio, il prodotto e la VERSIONE di ciascuno — che e' il motivo per
// cui vale la pena appoggiarsi a nmap invece di aprire socket da soli
// (port-scan fa quello, e resta utile dove nmap non c'e').
//
// nmap NON viene installato sull'host. Il plugin lo dichiara in Requires, e
// l'host esegue il plugin solo se il comando esiste nel rootfs dedicato del
// plugin, dove lo ha messo l'operatore:
//
//	make rootfs NAME=nmap-scan CMDS=nmap
//
// Nessun argomento arbitrario passa dalla configurazione alla riga di comando:
// le opzioni sono tipizzate e ogni valore che finisce in argv viene validato.
// nmap ha decine di flag che scrivono file, eseguono script NSE e cambiano
// bersaglio; una casella "extra args" nella GUI li renderebbe tutti raggiungibili
// da chi puo' modificare un workflow.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type config struct {
	Host     string `json:"host"`
	HostPath string `json:"host_path"`
	// Porte nella sintassi di nmap: "22,80,443", "1-1024", "U:53,T:22".
	// Vuoto = le 1000 porte piu' comuni secondo nmap.
	Porte string `json:"ports"`
	// TutteLePorte equivale a -p-.
	TutteLePorte bool `json:"all_ports"`
	// Versioni attiva -sV: e' cio' che porta prodotto e versione nel risultato.
	Versioni bool `json:"detect_versions"`
	// IntensitaVersioni (--version-intensity, 0-9): 0 = solo le sonde piu'
	// probabili, quindi veloce; 9 = tutte. E' un puntatore perche' 0 e' un
	// valore che si vuole poter chiedere davvero — su un servizio che nmap non
	// riconosce l'intensita' alta costa decine di secondi per porta — e con un
	// int semplice sarebbe indistinguibile da "non impostato".
	IntensitaVersioni *int `json:"version_intensity"`
	// SistemaOperativo attiva -O. Richiede privilegi di rete: senza, nmap lo
	// salta e il campo resta vuoto.
	SistemaOperativo bool `json:"detect_os"`
	// SenzaPing salta la fase di scoperta (-Pn): serve sugli host che non
	// rispondono al ping ma hanno servizi attivi.
	SenzaPing bool `json:"no_ping"`
	// Ritmo e' il timing template di nmap, da 0 (paranoico) a 5 (insano).
	// Default 4.
	Ritmo int `json:"timing"`
	// TimeoutMs limita l'intera esecuzione. Default 120000.
	TimeoutMs int `json:"timeout_ms"`
}

type nmapscan struct{}

func (nmapscan) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "nmap-scan",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Scansiona un host con nmap e, per ogni porta TCP aperta, riconosce servizio, prodotto e versione (anche come CPE), il dato che serve per cercare le CVE. Richiede nmap nel rootfs del plugin; emette un finding open-port per porta aperta.",
		Requires:    []string{"nmap"},
		// net:public e net:private: nmap va verso l'host della config;
		// intrusive perché è una scansione di porte con riconoscimento dei servizi.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
		// RawNetwork: nmap apre i socket da sé, senza netguard e senza il
		// proxy (non è HTTP): gli ambiti autorizzati non arrivano alle sue
		// connessioni, resta il controllo preventivo dei bersagli.
		RawNetwork: true,
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Host","description":"IP, hostname o CIDR (al massimo /16 IPv4, /112 IPv6). Vuoto = preso dal nodo a monte"},
    "host_path":{"type":"string","title":"Host dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. host"},
    "ports":{"type":"string","title":"Porte","description":"Sintassi nmap: 22,80,443 · 1-1024. Vuoto = le 1000 piu' comuni"},
    "all_ports":{"type":"boolean","title":"Tutte le porte","default":false,"description":"Equivale a -p- : lento"},
    "detect_versions":{"type":"boolean","title":"Rileva le versioni","default":true,"description":"-sV : e' cio' che riempie prodotto e versione"},
    "version_intensity":{"type":"integer","title":"Intensita' rilevamento (0-9)","description":"Vuoto = il default di nmap (7). 0 e' molto piu' veloce sui servizi che nmap non riconosce"},
    "detect_os":{"type":"boolean","title":"Rileva il sistema operativo","default":false,"description":"-O : richiede privilegi di rete, altrimenti viene saltato"},
    "no_ping":{"type":"boolean","title":"Salta la scoperta","default":true,"description":"-Pn : necessario sugli host che non rispondono al ping"},
    "timing":{"type":"integer","title":"Ritmo (0-5)","default":4},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "host", Type: plugincontract.TypeAny, Description: "Host da scansionare (stringa o oggetto, vedi host_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "scanresult", Description: "host, porte aperte, servizi con versione"},
			{Name: "services", Type: plugincontract.TypeAny, Description: "Una riga per porta aperta: porta, servizio, prodotto, versione"},
			{Name: "open_ports", Type: "portlist", Description: "Solo le porte aperte"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Un finding open-port per porta aperta, con prodotto e versione"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"port", "state", "service", "product", "version"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Servizi e versioni di un server, con le CVE note",
				Description: "Le 1000 porte più comuni secondo nmap, con il rilevamento delle versioni. La tabella mostra servizio, prodotto e versione di ogni porta aperta; il result va a cve-lookup, e finding-filter lascia notificare solo le CVE gravi.",
				Config:      json.RawMessage(`{"host":"192.0.2.20","detect_versions":true,"no_ping":true}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "finding-filter", "notify"},
			},
			{
				Title:       "Scansione rapida di poche porte",
				Description: "Solo le porte che interessano, con intensità di rilevamento 0: molto più veloce sui servizi che nmap non riconosce, a prezzo di qualche versione mancante. Adatta a un controllo frequente; i finding open-port vanno a risk-score e al piano di rimedio.",
				Config:      json.RawMessage(`{"host":"app.example.com","ports":"22,80,443,8080","detect_versions":true,"version_intensity":0,"no_ping":true,"timeout_ms":60000}`),
				Chain:       []string{"nmap-scan", "risk-score", "remediation-advisor", "notify"},
			},
			{
				Title:       "Tutte le porte, confrontate con l'inventario",
				Description: "Prova tutte le 65535 porte TCP: è lento, quindi il timeout sale a 9 minuti, sotto quello del nodo. open_ports va a baseline-diff, che segnala solo le porte aperte o chiuse rispetto all'inventario atteso.",
				Config:      json.RawMessage(`{"host":"198.51.100.7","all_ports":true,"no_ping":true,"timing":4,"timeout_ms":540000}`),
				Chain:       []string{"import-inventory", "nmap-scan", "baseline-diff", "alert", "notify"},
			},
		},
	}
}

func main() { serve.Serve(nmapscan{}) }
