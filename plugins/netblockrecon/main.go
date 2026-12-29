// netblock-recon parte dallo spazio IP dell'organizzazione (ASN, CIDR, IP)
// e ne ricava gli asset:
//
//   - per un ASN, i prefissi annunciati e l'intestatario da RIPEstat
//     (announced-prefixes, as-overview), con sourceapp e un limite di
//     richieste condiviso fra le esecuzioni;
//   - per ogni prefisso pubblico, il blocco registrato presso il RIR via RDAP
//     (bootstrap di IANA) e l'etichetta del provider cloud
//     (plugins/cloudranges);
//   - per i prefissi piccoli (IPv4 fino a /22 di default), i PTR di ogni
//     indirizzo e, se richiesto, i SAN del certificato TLS con un solo
//     handshake sulla porta 443.
//
// Un seme "org:<testo>" non si espande: RIPEstat propone gli ASN il cui nome
// somiglia al testo, e una persona sceglie quali aggiungere ai semi. Un ASN
// sbagliato porta su IP di terzi: per questo le uscite vanno sempre a
// surface-scope prima di qualunque scansione.
//
// Finding "netblock-asset" (info, key ip/<indirizzo>) per ogni IP in uso
// (con un PTR o un certificato TLS), sull'asset del seme: con
// finding-events(new/resolved) danno il delta degli IP fra un run e
// l'altro. Se RIPEstat non risponde per un ASN, se un PTR non si conclude o
// se gli IP superano i tetti, i finding non vengono emessi.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type netblockrecon struct{}

func (netblockrecon) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "netblock-recon",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryInventory,
		Description: "Discovery dallo spazio IP: da ASN, CIDR o IP ricava prefissi annunciati (RIPEstat), blocchi RDAP, provider cloud e, sui blocchi piccoli, PTR e SAN TLS facoltativi. org:<nome> dà solo suggerimenti di ASN. Uscite da passare a surface-scope; finding netblock-asset per gli IP in uso.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "seeds":{"type":"array","title":"Semi","items":{"type":"string"},"maxItems":50,"description":"ASN (AS64500), CIDR (203.0.113.0/24), IP o org:<nome> (solo suggerimenti di ASN). Vuoto = dal nodo a monte"},
    "seed_path":{"type":"string","title":"Semi dal dato","description":"Campo da cui leggerli se in ingresso arriva un oggetto"},
    "ptr":{"type":"boolean","title":"Reverse DNS","default":true,"description":"Risolve il PTR di ogni indirizzo dei prefissi piccoli"},
    "ptr_max_prefix":{"type":"integer","title":"Prefisso IPv4 più grande da enumerare","default":22,"minimum":16,"maximum":32,"description":"22 = si enumerano i prefissi da /22 (1024 indirizzi) in giù. IPv6 solo da /120"},
    "tls_sans":{"type":"boolean","title":"SAN TLS","default":false,"description":"Un handshake TLS verso ogni indirizzo enumerato, per leggere i nomi del certificato. Traffico diretto verso gli IP: attivalo solo su semi certi"},
    "tls_port":{"type":"integer","title":"Porta TLS","default":443,"minimum":1,"maximum":65535},
    "include_ipv6":{"type":"boolean","title":"Prefissi IPv6","default":true},
    "rdap":{"type":"boolean","title":"Blocchi RDAP","default":true,"description":"Legge presso il RIR il blocco registrato di ogni prefisso pubblico"},
    "cloud_providers":{"type":"array","title":"Provider cloud","items":{"type":"string","enum":["aws","gcp","azure","cloudflare","fastly","oracle"]},"description":"Elenchi con cui etichettare prefissi e IP. Vuoto = tutti"},
    "cloud_ranges_offline":{"type":"boolean","title":"Elenchi cloud senza rete","default":false},
    "resolver":{"type":"string","title":"Resolver DNS","description":"IP del resolver per i PTR, porta facoltativa (es. 9.9.9.9). Vuoto = quello di sistema"},
    "iterate":{"type":"boolean","title":"Un giro per IP","default":false,"description":"Se attivo i nodi a valle ricevono un IP in uso alla volta sulla porta hosts. Spento (default) ricevono le liste, da passare a surface-scope"},
    "max_prefixes":{"type":"integer","title":"Massimo prefissi","default":200,"minimum":1,"maximum":2000},
    "max_ips":{"type":"integer","title":"Massimo indirizzi enumerati","default":4096,"minimum":1,"maximum":16384},
    "max_tls":{"type":"integer","title":"Massimo handshake TLS","default":256,"minimum":1,"maximum":2048},
    "max_rdap":{"type":"integer","title":"Massimo richieste RDAP","default":50,"minimum":1,"maximum":200},
    "concurrency":{"type":"integer","title":"Query in parallelo","default":20,"minimum":1,"maximum":100},
    "query_timeout_ms":{"type":"integer","title":"Timeout per query (ms)","default":3000,"minimum":1,"maximum":10000},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":300000,"minimum":1,"maximum":600000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "seeds", Type: plugincontract.TypeAny, Description: "ASN, CIDR, IP o org:<nome>: stringa, lista o oggetto (vedi seed_path). Usato solo se seeds in config è vuoto"},
		},
		Outputs: []plugincontract.Port{
			{Name: "hosts", Type: "host", Description: "Gli IP in uso: uno per giro con iterate attivo, altrimenti la lista"},
			{Name: "ips", Type: plugincontract.TypeAny, Description: "Lista ordinata degli IP in uso (con un PTR o un certificato TLS)"},
			{Name: "names", Type: plugincontract.TypeAny, Description: "Nomi dai PTR e dai SAN TLS, senza wildcard: anche di terzi, vanno filtrati con surface-scope"},
			{Name: "prefixes", Type: plugincontract.TypeAny, Description: "Un oggetto per prefisso: seme, ASN, intestatario, blocco RDAP, cloud, enumerato, IP in uso"},
			{Name: "result", Type: plugincontract.TypeAny, Description: "Per seme: tipo, ASN, prefissi, errori; suggerimenti per org:, conteggi, fonti cloud, avvisi"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding netblock-asset, uno per IP in uso. Assente se il controllo è incompleto"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"seed", "prefix", "asn", "holder", "rdap_name", "country", "cloud", "enumerated", "in_use"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Dall'ASN allo scope",
				Description: "Si parte dall'ASN dell'organizzazione: i prefissi annunciati diventano reti, i PTR dei blocchi piccoli diventano nomi. I nomi possono essere di terzi (hosting, ISP): surface-scope tiene solo quelli nello scope prima di port-scan.",
				Config:      json.RawMessage(`{"seeds":["AS64500"],"ptr_max_prefix":22}`),
				Chain:       []string{"netblock-recon", "surface-scope", "port-scan", "nmap-scan", "cve-lookup"},
			},
			{
				Title:       "Delta degli IP in uso",
				Description: "Ogni settimana si rileggono i blocchi propri, con i SAN TLS: un IP che compare (nuovo PTR o nuovo servizio TLS) o sparisce diventa un evento new o resolved di finding-events, che markdown-report raccoglie in un rapporto \"delta IP\".",
				Config:      json.RawMessage(`{"seeds":["203.0.113.0/24","198.51.100.0/24"],"tls_sans":true,"resolver":"9.9.9.9"}`),
				Chain:       []string{"netblock-recon", "finding-events", "markdown-report"},
			},
			{
				Title:       "Trovare l'ASN dell'organizzazione",
				Description: "Con org:<nome> RIPEstat propone gli ASN il cui nome somiglia al testo: escono in result.suggestions e non vengono espansi. Una persona verifica quale è davvero dell'organizzazione e lo aggiunge ai semi; il CIDR noto intanto si legge come sempre.",
				Config:      json.RawMessage(`{"seeds":["org:Example S.p.A.","203.0.113.0/24"],"ptr":false,"include_ipv6":false}`),
				Chain:       []string{"netblock-recon", "markdown-report"},
			},
		},
		// net:public e net:private: RIPEstat e RDAP, PTR al resolver della
		// config, handshake TLS verso gli IP dei CIDR indicati; intrusive perché
		// con tls_sans apre un handshake per ogni indirizzo di un blocco.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
	}
}

var Plugin plugincontract.Plugin = netblockrecon{}

func main() { serve.Serve(Plugin) }
