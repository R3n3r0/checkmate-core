// dns-audit verifica la configurazione dei nameserver autoritativi di un
// dominio: trasferimento di zona (AXFR) aperto, DNSSEC (DS presso il padre,
// DNSKEY, firme RRSIG valide e non in scadenza), resolver ricorsivo aperto sui
// nameserver, record wildcard e delega (lame delegation, nameserver unico,
// nameserver tutti nella stessa rete).
//
// Le query "di servizio" (NS, indirizzi dei nameserver, DS) vanno al resolver
// di sistema o a quello in configurazione; quelle di verifica vanno ai
// nameserver autoritativi del dominio. I nameserver li sceglie, di fatto, chi
// scrive il workflow indicando il dominio: tutte quelle connessioni, UDP e
// TCP, passano da netguard. Passa da netguard anche il resolver indicato in
// configurazione; quello di sistema no, perche' lo sceglie l'operatore.
//
// Del trasferimento di zona non si conserva nulla: si contano i record e si
// tengono al massimo cinque nomi d'esempio.
package main

import (
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type config struct {
	// Dominio da verificare (l'apice di una zona). Accetta anche una URL o un
	// indirizzo email. Vuoto = preso dal dato in ingresso.
	Dominio string `json:"domain"`
	// DominioPath estrae il dominio da un oggetto in ingresso.
	DominioPath string `json:"domain_path"`
	// Resolver "ip:porta" per le query di servizio. Vuoto = di sistema.
	Resolver string `json:"resolver"`
	// Controlli da eseguire. Vuoto = tutti.
	Controlli []string `json:"checks"`
	// NomeSonda e' il nome, estraneo al dominio, chiesto ai nameserver per
	// capire se fanno da resolver ricorsivo. Default example.com.
	NomeSonda string `json:"probe_name"`
	// MaxNameserver verificati. Default 8.
	MaxNameserver int `json:"max_nameservers"`
	// MaxRecordAXFR: oltre, il conteggio del trasferimento si ferma.
	MaxRecordAXFR int `json:"axfr_max_records"`
	// OreAvvisoRRSIG: una firma che scade entro queste ore e' "in scadenza".
	OreAvvisoRRSIG int `json:"rrsig_warn_hours"`
	// TimeoutQueryMs di ogni singola query. Default 3000.
	TimeoutQueryMs int `json:"query_timeout_ms"`
	// TimeoutMs dell'intera verifica. Default 60000.
	TimeoutMs int `json:"timeout_ms"`
}

const (
	timeoutDefault      = 60 * time.Second
	timeoutQueryDefault = 3 * time.Second
	maxTimeoutMs        = 120000
	maxTimeoutQueryMs   = 10000
	maxNSDefault        = 8
	maxNSLimite         = 16
	maxAXFRDefault      = 100000
	maxAXFRLimite       = 1000000
	oreAvvisoDefault    = 24
	maxOreAvviso        = 24 * 60
	// maxIndirizziNS sono gli indirizzi provati per ogni nameserver.
	maxIndirizziNS = 4
	// maxCampioni sono i nomi della zona riportati quando l'AXFR e' aperto.
	maxCampioni      = 5
	maxLunghezzaNome = 253
	dimensioneEDNS   = 4096
	sondaDefault     = "example.com"
	sondaRiserva     = "example.net"
)

const kindDNSAudit = "dns-audit"

// controlli sono i nomi accettati in checks, nell'ordine di esecuzione.
var controlli = []string{"delegation", "axfr", "open-resolver", "wildcard", "dnssec"}

// portaNS e' la porta dei nameserver autoritativi. I test la cambiano.
var portaNS = "53"

// adesso e' l'ora usata per le scadenze delle firme. I test la fissano.
var adesso = time.Now

// file di sistema, sostituibile nei test.
var resolvConf = "/etc/resolv.conf"

// nuoviTrasporti e' sostituibile nei test: ritorna il trasporto per il
// resolver e quello per i nameserver autoritativi.
var nuoviTrasporti = func(resolverEsplicito bool, timeout time.Duration) (trasporto, trasporto) {
	return trasportoRete{guardato: resolverEsplicito, timeout: timeout}, trasportoRete{guardato: true, timeout: timeout}
}

type dnsaudit struct{}

func (dnsaudit) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "dns-audit",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Verifica i nameserver autoritativi di un dominio: trasferimento di zona (AXFR) concesso, DNSSEC (DS, DNSKEY, firme scadute o in scadenza), resolver ricorsivo aperto, wildcard, lame delegation, nameserver unico o tutti nella stessa rete. Non richiede strumenti esterni; emette finding dns-audit.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "domain":{"type":"string","title":"Dominio","description":"Apice della zona, es. example.com. Accetta anche una URL o un'email. Vuoto = preso dal nodo a monte"},
    "domain_path":{"type":"string","title":"Dominio dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. domain"},
    "resolver":{"type":"string","title":"Resolver","description":"ip:porta del resolver per le query di servizio (NS, indirizzi, DS). Vuoto = quello di sistema"},
    "checks":{"type":"array","title":"Controlli","description":"Vuoto = tutti","items":{"type":"string","enum":["delegation","axfr","open-resolver","wildcard","dnssec"]},"maxItems":5},
    "probe_name":{"type":"string","title":"Nome sonda","default":"example.com","description":"Nome estraneo al dominio chiesto ai nameserver per vedere se risolvono per conto di chiunque"},
    "max_nameservers":{"type":"integer","title":"Massimo nameserver","default":8,"minimum":1,"maximum":16},
    "axfr_max_records":{"type":"integer","title":"Record AXFR contati al massimo","default":100000,"minimum":1,"maximum":1000000},
    "rrsig_warn_hours":{"type":"integer","title":"Avviso scadenza firme (ore)","default":24,"minimum":1,"maximum":1440},
    "query_timeout_ms":{"type":"integer","title":"Timeout per query (ms)","default":3000,"maximum":10000},
    "timeout_ms":{"type":"integer","title":"Timeout totale (ms)","default":60000,"maximum":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "domain", Type: plugincontract.TypeAny, Description: "Dominio da verificare (stringa o oggetto, vedi domain_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "dnsauditresult", Description: "Nameserver, esito di AXFR, ricorsione, wildcard e DNSSEC"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding dns-audit"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"check", "ok", "severity", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Igiene DNS di un dominio",
				Description: "Controllo periodico completo con il resolver di sistema: trasferimento di zona, DNSSEC, ricorsione aperta, wildcard e delega. Nella tabella vedi una riga per controllo e per nameserver; i finding (per esempio un AXFR concesso) arrivano a notify con markdown-report.",
				Config:      json.RawMessage(`{"domain":"example.com"}`),
				Chain:       []string{"dns-audit", "markdown-report", "notify"},
			},
			{
				Title:       "Sorveglianza delle firme DNSSEC",
				Description: "Solo DNSSEC e delega, con avviso tre giorni prima che le firme RRSIG scadano: utile quando la firma della zona è affidata a un processo che può fermarsi in silenzio.",
				Config:      json.RawMessage(`{"domain":"example.com","checks":["dnssec","delegation"],"rrsig_warn_hours":72}`),
				Chain:       []string{"dns-audit", "notify"},
			},
			{
				Title:       "Zone interne su un resolver dedicato",
				Description: "Un csv con colonna domain manda le zone una alla volta; le query di servizio vanno al resolver interno indicato. Timeout per query più lungo per nameserver lenti; collect raccoglie i risultati per un report unico.",
				Config:      json.RawMessage(`{"domain_path":"domain","resolver":"10.0.0.53:53","query_timeout_ms":5000,"max_nameservers":4}`),
				Chain:       []string{"csv", "dns-audit", "collect", "markdown-report"},
			},
		},
		// net:public e net:private verso i nameserver del dominio e il resolver
		// della config; intrusive perché tenta il trasferimento di zona (AXFR) e
		// prova la ricorsione aperta, che i nameserver registrano come
		// ricognizione.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
	}
}

var Plugin plugincontract.Plugin = dnsaudit{}

func main() { serve.Serve(Plugin) }
