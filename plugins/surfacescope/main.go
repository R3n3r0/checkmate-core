// surface-scope e' il punto unico in cui la superficie esterna scoperta
// diventa un elenco di bersagli. Riceve le uscite dei nodi di discovery
// (subdomain-enum, cloud-inventory, liste di nomi, URL, finding), le
// normalizza e le deduplica tenendo la provenienza, e applica lo scope:
// suffissi di dominio, reti CIDR IPv4/IPv6 ed esclusioni, che vincono sempre.
//
// Lo scope e' obbligatorio. I nodi di discovery restano permissivi (crt.sh
// riporta anche nomi di terzi, un IP cloud puo' essere stato riassegnato) e
// lo scope si applica solo qui: cio' che esce da surface-scope si puo'
// collegare agli scanner attivi, cio' che resta fuori finisce in
// out_of_scope e non viene mai toccato.
//
// Se e' collegato un inventario dichiarato (CMDB, CSV), gli asset nello
// scope che l'inventario non conosce diventano finding shadow-asset.
//
// Il plugin non fa rete: le etichette cloud degli IP vengono dallo snapshot
// incorporato in plugins/cloudranges.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type surfacescope struct{}

func (surfacescope) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "surface-scope",
		Version:     "0.2.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryInventory,
		Description: "Unisce le uscite della discovery (subdomain-enum, cloud-inventory, liste di nomi, IP e URL) in un elenco unico con la provenienza e applica lo scope obbligatorio: domini, CIDR ed esclusioni. Solo ciò che è nello scope arriva agli scanner; con un inventario collegato emette finding shadow-asset.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "domains":{"type":"array","title":"Domini nello scope","items":{"type":"string"},"maxItems":200,"description":"Suffissi: example.com vale anche per www.example.com. Serve almeno un dominio o una rete"},
    "cidrs":{"type":"array","title":"Reti nello scope","items":{"type":"string"},"maxItems":200,"description":"CIDR IPv4/IPv6, es. 203.0.113.0/24 (al minimo /8 e /16)"},
    "exclude":{"type":"array","title":"Esclusioni","items":{"type":"string"},"maxItems":500,"description":"Nomi esatti, domini (*.partner.example.com), IP o CIDR. Vincono sempre sullo scope"},
    "exclude_providers":{"type":"array","title":"Provider esclusi","items":{"type":"string","enum":["aws","gcp","azure","cloudflare","fastly","oracle"]},"description":"IP di questi provider sempre fuori scope, anche se in cidrs (es. le CDN, con IP condivisi)"},
    "labels":{"type":"object","title":"Nomi delle provenienze","additionalProperties":{"type":"string","maxLength":40},"description":"Es. {\"sources\":\"crt.sh\",\"sources_b\":\"aws\"}. Default: il nome della porta"},
    "derive_urls":{"type":"boolean","title":"URL dai nomi","default":false,"description":"Aggiunge https://<nome> per i nomi nello scope arrivati senza URL"},
    "iterate":{"type":"boolean","title":"Un giro per host","default":true,"description":"Se attivo i nodi a valle ricevono un host alla volta sulla porta host; se spento ricevono le liste intere su hosts, urls e assets"},
    "max_items":{"type":"integer","title":"Massimo host nello scope","default":1000,"minimum":1,"maximum":1000,"description":"Oltre, il nodo fallisce con un errore: meglio restringere lo scope che scansionare a metà"},
    "expected_inputs":{"type":"integer","title":"Fonti attese","default":1,"minimum":1,"maximum":4,"description":"Porte di discovery (sources, sources_b, sources_c, search) che devono arrivare perché i finding shadow-asset siano emessi"},
    "shadow_severity":{"type":"string","title":"Gravità degli shadow asset","enum":["info","low","medium","high"],"default":"medium"},
    "cloud_labels":{"type":"boolean","title":"Etichette cloud degli IP","default":true,"description":"Provider, servizio e regione dagli elenchi pubblici dei provider (snapshot incorporato, senza rete)"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: portaSorgenti, Type: plugincontract.TypeAny, Description: "Discovery: nomi, IP, URL, righe di subdomain-enum o cloud-inventory, finding, liste (anche di collect) o oggetti di merge. Serve questa porta o search"},
			{Name: portaSorgentiB, Type: plugincontract.TypeAny, Description: "Una seconda fonte di discovery, senza bisogno di merge"},
			{Name: portaSorgentiC, Type: plugincontract.TypeAny, Description: "Una terza fonte di discovery"},
			{Name: portaRicerca, Type: plugincontract.TypeUnscoped, Description: "I bersagli di internet-search-discovery (Shodan, Censys), che possono essere di terzi: è l'unico ingresso a cui quella porta si collega"},
			{Name: portaInventario, Type: "inventory", Description: "Inventario dichiarato (CSV, CMDB): nomi, *.domini, IP o CIDR. Se collegato, ciò che manca diventa shadow-asset"},
		},
		Outputs: []plugincontract.Port{
			{Name: portaHost, Type: "host", Description: "Un host nello scope per giro (con iterate attivo)"},
			{Name: "hosts", Type: plugincontract.TypeAny, Description: "Tutti gli host nello scope (nomi, poi IP)", Discovery: true},
			{Name: "urls", Type: plugincontract.TypeAny, Description: "Le URL nello scope (e quelle derivate con derive_urls)"},
			{Name: "assets", Type: plugincontract.TypeAny, Description: "Gli asset nello scope con tipo, provenienza, etichette cloud e presenza nell'inventario"},
			{Name: "out_of_scope", Type: plugincontract.TypeAny, Description: "Ciò che è rimasto fuori, con il motivo"},
			{Name: "summary", Type: plugincontract.TypeAny, Description: "Conteggi per tipo e per fonte, fonti arrivate, avvisi"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding shadow-asset. Solo con l'inventario collegato e tutte le fonti attese arrivate"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"value", "type", "scope", "reason", "sources", "cloud", "inventory"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Dai sottodomini alle porte, solo nello scope",
				Description: "subdomain-enum (iterate spento) passa tutti i nomi trovati nei certificati, anche quelli di fornitori e partner: surface-scope tiene solo example.com ed example.org, toglie il dominio del partner e manda a port-scan un host alla volta.",
				Config:      json.RawMessage(`{"domains":["example.com","example.org"],"exclude":["*.partner.example.com","legacy.example.com"],"labels":{"sources":"crt.sh"}}`),
				Chain:       []string{"subdomain-enum", "surface-scope", "port-scan", "tls-check"},
			},
			{
				Title:       "Certificati e cloud insieme, senza CDN",
				Description: "I nomi di subdomain-enum su sources e gli IP pubblici di cloud-inventory su sources_b: lo scope tiene il dominio e le reti dell'azienda e scarta gli IP di Cloudflare e Fastly, condivisi con altri clienti. Le URL derivate vanno a http-headers.",
				Config:      json.RawMessage(`{"domains":["example.com"],"cidrs":["203.0.113.0/24","2001:db8:100::/48"],"exclude_providers":["cloudflare","fastly"],"labels":{"sources":"crt.sh","sources_b":"aws"},"derive_urls":true,"iterate":false}`),
				Chain:       []string{"subdomain-enum", "cloud-inventory", "surface-scope", "split", "http-headers"},
			},
			{
				Title:       "Shadow asset rispetto all'inventario",
				Description: "Un csv in modo table con l'inventario dichiarato (nomi, *.domini, IP o reti) sulla porta inventory: ogni nome di subdomain-enum nello scope che l'inventario non conosce diventa un finding shadow-asset, e finding-events avvisa solo dei nuovi.",
				Config:      json.RawMessage(`{"domains":["example.com"],"expected_inputs":1,"shadow_severity":"medium","iterate":false}`),
				Chain:       []string{"subdomain-enum", "csv", "surface-scope", "finding-events", "notify"},
			},
			{
				Title:       "Risultati di Shodan o Censys solo nello scope",
				Description: "internet-search-discovery trova gli host che rispondono a una query su Shodan, che possono essere di terzi: la sua uscita si collega solo all'ingresso search. Lo scope tiene il dominio e la rete dell'azienda e scarta il resto in out_of_scope.",
				Config:      json.RawMessage(`{"domains":["example.com"],"cidrs":["203.0.113.0/24"],"labels":{"search":"shodan"},"iterate":false}`),
				Chain:       []string{"internet-search-discovery", "surface-scope", "split", "port-scan"},
			},
		},
		// none: unisce e filtra gli ingressi; i range cloud vengono solo dallo
		// snapshot embedded (SoloSnapshot).
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

var Plugin plugincontract.Plugin = surfacescope{}

func main() { serve.Serve(Plugin) }
