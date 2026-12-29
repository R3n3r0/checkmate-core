// asn-lookup arricchisce gli asset (IP, o nomi risolti) con ASN, holder,
// prefisso annunciato e paese, dalla RIPEstat Data API
// (https://stat.ripe.net/data/<call>/data.json):
//
//   - network-info: ASN di origine e prefisso che copre l'IP;
//   - as-overview: holder dell'AS (in cache per 24 ore);
//   - rir-stats-country: paese di registrazione presso il RIR (default), o
//     maxmind-geo-lite: paese di geolocalizzazione (country_source: geo).
//
// L'uscita principale e' la tabella "result". Finding (kind "exposure", key
// "geo/asn") solo con la regola configurata: allowed_countries e/o
// allowed_asns, e un asset con un IP fuori da quanto ammesso. I finding in
// ingresso passano a valle invariati; se una richiesta a RIPEstat fallisce
// l'uscita findings manca (vedi plugins/enrich).
package main

import (
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/enrich"
)

const (
	urlRIPEstat = "https://stat.ripe.net/data"
	// EnvURLRIPEstat sostituisce la base dell'API; esiste per i test.
	EnvURLRIPEstat = "ASN_LOOKUP_RIPESTAT_URL"

	kind            = "exposure"
	chiaveFinding   = "geo/asn"
	sourceApp       = "checkmate"
	maxRisposta     = 1 << 20
	maxAssetDefault = 50
	maxAssetMassimo = 500
	maxIPPerNome    = 4
	maxRegole       = 500
	durataHolder    = 24 * time.Hour
	maxHolderCache  = 10000
	dnsTimeout      = 5 * time.Second
	riferimento     = "https://stat.ripe.net/"
)

// RIPEstat chiede di non superare 8 richieste contemporanee; qui sono
// sequenziali e al massimo 4 al secondo, condivise fra le esecuzioni.
var limite = &enrich.Limitatore{Max: 4, Finestra: time.Second}

// nuovoRisolutore e' sostituibile nei test.
var nuovoRisolutore = enrich.RisolutoreNetguard

type asnlookup struct{}

func (asnlookup) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "asn-lookup",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Per ogni IP o nome ricevuto trova la rete che lo annuncia (ASN e intestatario), il prefisso e il paese, dal servizio pubblico RIPEstat: non serve una chiave API. Se indichi paesi o ASN ammessi, emette finding exposure per gli asset ospitati altrove.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "allowed_countries":{"type":"array","items":{"type":"string"},"title":"Paesi ammessi","description":"Codici ISO 3166 a due lettere, es. IT, DE. Vuoto = nessuna regola sul paese"},
    "allowed_asns":{"type":"array","items":{"type":"integer"},"title":"ASN ammessi","description":"es. 3269, 12874. Vuoto = nessuna regola sull'ASN"},
    "country_source":{"type":"string","title":"Fonte del paese","enum":["rir","geo"],"default":"rir","description":"rir: paese di registrazione presso il RIR. geo: geolocalizzazione (MaxMind GeoLite via RIPEstat)"},
    "resolve_hostnames":{"type":"boolean","title":"Risolvi i nomi","default":true,"description":"Per gli asset che sono nomi, controlla fino a 4 loro IP"},
    "severity":{"type":"string","title":"Gravita' dei finding","enum":["info","low","medium","high"],"default":"medium"},
    "max_assets":{"type":"integer","title":"Massimo asset","default":50,"minimum":1,"maximum":500},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000,"minimum":1,"maximum":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: enrich.PortaAsset, Type: plugincontract.TypeAny, Description: "IP o nomi: stringa, lista, oggetti con host/ip, result di nmap-scan"},
			{Name: enrich.PortaFindings, Type: plugincontract.TypeFindings, Description: "Finding da cui prendere gli asset; passano a valle invariati"},
		},
		Outputs: []plugincontract.Port{
			{Name: enrich.PortaRisultato, Type: plugincontract.TypeAny, Description: "Una riga per asset e IP: asn, holder, prefix, country"},
			{Name: enrich.PortaFindings, Type: plugincontract.TypeFindings, Description: "Finding in ingresso piu' i finding exposure geo/asn. Assente se RIPEstat non ha risposto"},
			{Name: enrich.PortaToccati, Type: plugincontract.TypeFindings, Description: "Solo i finding geo/asn"},
			{Name: enrich.PortaNonControllati, Type: plugincontract.TypeFindings, Description: "I finding in ingresso invariati, quando il controllo e' incompleto"},
			{Name: enrich.PortaSommario, Type: plugincontract.TypeAny, Description: "Conteggi, richieste, avvisi"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"asset", "ip", "asn", "holder", "prefix", "country", "status"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Chi ospita i miei indirizzi pubblici",
				Description: "Un csv in modo table con una colonna host passa l'intero elenco in un colpo solo. Nella tabella vedi, per ogni asset e IP, l'ASN, l'intestatario della rete, il prefisso e il paese. Senza regole non nasce alcun finding: è un inventario.",
				Config:      json.RawMessage(`{"max_assets":100}`),
				Chain:       []string{"csv", "asn-lookup"},
			},
			{
				Title:       "Avviso per server fuori dall'Europa",
				Description: "Per ogni sottodominio trovato, controlla dove sono geolocalizzati i suoi IP. Un IP fuori dai paesi ammessi apre un finding exposure di gravità high, che esce anche sulla porta matched: da lì alert e notify avvisano solo quando c'è qualcosa.",
				Config:      json.RawMessage(`{"allowed_countries":["IT","DE","FR","NL","IE"],"country_source":"geo","severity":"high"}`),
				Chain:       []string{"subdomain-enum", "asn-lookup", "notify"},
			},
			{
				Title:       "Solo le reti dei fornitori autorizzati",
				Description: "Prende gli asset dai finding di una scansione e verifica che ogni IP sia annunciato da uno degli ASN dei fornitori con cui c'è un contratto. I finding della scansione passano a valle invariati, con in più gli exposure per gli host su reti inattese, verso il report.",
				Config:      json.RawMessage(`{"allowed_asns":[64500,64501],"severity":"medium"}`),
				Chain:       []string{"nmap-scan", "asn-lookup", "markdown-report"},
			},
		},
		// net:public: interroga solo l'API pubblica di RIPEstat, senza chiave.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic},
	}
}

func main() { serve.Serve(asnlookup{}) }
