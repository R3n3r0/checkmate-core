// dangling-dns cerca i record DNS rimasti a puntare verso risorse che non ci
// sono piu' e che qualcun altro puo' prendere:
//
//   - NS: una zona delegata a nameserver il cui dominio non e' registrato o
//     e' scaduto (chi lo registra risponde per la zona), oppure a nameserver
//     che non servono piu' la zona (delega orfana: la zona cancellata presso
//     il provider DNS e la delega rimasta);
//   - MX: la posta di un nome verso un dominio non registrato o scaduto;
//   - A/AAAA: un nome che punta a un IP di un provider cloud che non e'
//     nell'inventario cloud collegato e non risponde su 80/443, cioe' un IP
//     probabilmente rilasciato e riassegnabile ad altri clienti.
//
// I CNAME sono di subdomain-takeover. Il plugin produce solo evidenze: non
// registra domini, non crea zone, non rivendica IP. Le query DNS ai
// nameserver autoritativi, le richieste RDAP (bootstrap IANA) e le sonde TCP
// passano da netguard.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type danglingdns struct{}

func (danglingdns) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "dangling-dns",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Record DNS rimasti verso risorse che altri possono prendere: NS con dominio non registrato o deleghe orfane, MX verso domini scaduti, A/AAAA verso IP cloud fuori inventario e irraggiungibili. Solo osservazione (DNS, RDAP, TCP 80/443); emette finding dangling-dns.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "hosts":{"type":"array","title":"Nomi","items":{"type":"string"},"maxItems":1000,"description":"Domini e sottodomini da controllare. Vuoto = presi dal nodo a monte (un nome, una lista o l'uscita subdomains di subdomain-enum)"},
    "host_path":{"type":"string","title":"Nomi dal dato","description":"Campo da cui leggerli se in ingresso arriva un oggetto"},
    "checks":{"type":"array","title":"Controlli","items":{"type":"string","enum":["ns","mx","a"]},"description":"Vuoto = ns e mx. Il controllo a richiede l'inventario cloud sulla porta cloud_assets"},
    "resolver":{"type":"string","title":"Resolver DNS","description":"IP del resolver ricorsivo, porta facoltativa (es. 1.1.1.1 o 9.9.9.9:53). Vuoto = quello di sistema"},
    "cloud_providers":{"type":"array","title":"Provider cloud","items":{"type":"string","enum":["aws","gcp","azure","oracle","cloudflare","fastly"]},"description":"IP considerati riassegnabili. Vuoto = aws, gcp, azure, oracle"},
    "probe_ports":{"type":"array","title":"Porte di raggiungibilità","items":{"type":"integer","minimum":1,"maximum":65535},"maxItems":4,"description":"Porte TCP provate sugli IP cloud. Vuoto = 80 e 443"},
    "cloud_ranges_offline":{"type":"boolean","title":"Elenchi cloud senza rete","default":false,"description":"Usa solo lo snapshot incorporato degli intervalli dei provider"},
    "concurrency":{"type":"integer","title":"Nomi in parallelo","default":10,"minimum":1,"maximum":50},
    "max_hosts":{"type":"integer","title":"Massimo nomi","default":200,"minimum":1,"maximum":1000},
    "max_rdap":{"type":"integer","title":"Massimo domini via RDAP","default":50,"minimum":1,"maximum":200},
    "query_timeout_ms":{"type":"integer","title":"Timeout per query (ms)","default":3000,"minimum":1,"maximum":10000},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000,"minimum":1,"maximum":600000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "hosts", Type: plugincontract.TypeAny, Required: true, Description: "Un nome, una lista di nomi o l'uscita subdomains di subdomain-enum"},
			{Name: "cloud_assets", Type: plugincontract.TypeAny, Description: "Inventario cloud (assets o hosts di cloud-inventory): gli IP che l'organizzazione possiede davvero. Necessario al controllo a"},
			{Name: "netblocks", Type: plugincontract.TypeAny, Description: "Reti proprie (CIDR o IP): un record verso queste reti non e' mai dangling"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "danglingdns", Description: "Esito di ogni controllo per nome e target"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding dangling-dns: a/<ip>, ns/<ns>, mx/<mx>. Assente se un controllo non e' andato a buon fine"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"host", "check", "target", "state", "severity", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Deleghe e posta di tutti i sottodomini",
				Description: "subdomain-enum (iterate spento) passa l'elenco intero sulla porta hosts: per ogni nome che è l'apice di una zona si controllano i nameserver delegati, e per ogni nome i record MX. Un NS con dominio non registrato è high: va tolto subito dalla delega.",
				Config:      json.RawMessage(`{"checks":["ns","mx"],"concurrency":20}`),
				Chain:       []string{"subdomain-enum", "dangling-dns", "notify"},
			},
			{
				Title:       "IP cloud abbandonati, con l'inventario AWS",
				Description: "Gli asset di cloud-inventory (iterate spento) vanno sulla porta cloud_assets: un nome che punta a un IP AWS che non è fra i propri e non risponde su 80/443 diventa un finding a/<ip>. finding-correlate e notify chiudono la catena.",
				Config:      json.RawMessage(`{"checks":["a","ns","mx"],"cloud_providers":["aws"],"probe_ports":[80,443]}`),
				Chain:       []string{"subdomain-enum", "cloud-inventory", "dangling-dns", "finding-correlate", "notify"},
			},
			{
				Title:       "Domini noti con un resolver scelto",
				Description: "Una lista fissa di domini aziendali, risolti con un resolver pubblico invece di quello di sistema. Insieme a dns-audit su finding-correlate, una delega orfana e un nameserver lame sulla stessa zona diventano una issue sola.",
				Config:      json.RawMessage(`{"hosts":["example.com","example.org","dev.example.com"],"resolver":"9.9.9.9"}`),
				Chain:       []string{"dangling-dns", "dns-audit", "finding-correlate"},
			},
		},
		// net:public verso RDAP e il bootstrap IANA; net:private perché risolve i
		// nomi della config o degli ingressi, anche con il resolver della config,
		// e apre una connessione TCP sulle probe_ports degli IP trovati. Solo
		// osservazione.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate},
	}
}

var Plugin plugincontract.Plugin = danglingdns{}

func main() { serve.Serve(Plugin) }
