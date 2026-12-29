// kev-check confronta i finding CVE arrivati da monte (cve-lookup,
// shodan-host, osv-lookup) con il catalogo Known Exploited Vulnerabilities
// della CISA: una CVE nel catalogo e' sfruttata attivamente, e il finding
// sale a critical con dateAdded, dueDate, knownRansomwareCampaignUse e
// requiredAction in evidence.
//
// Il plugin passa a valle TUTTI i finding in ingresso, arricchiti o invariati,
// con la stessa impronta: vedi la documentazione di plugins/enrich e
// docs/plugins/kev-check.md per il perche'. Se il catalogo non e'
// scaricabile (e non c'e' una copia in memoria abbastanza recente) l'uscita
// findings manca e i finding escono invariati su "unchecked".
//
// Il catalogo (circa 1,5 MB) resta in memoria per cache_ttl_minutes: il
// processo subprocess serve piu' esecuzioni. La dimensione e il numero di
// voci hanno un tetto.
package main

import (
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/enrich"
)

const (
	urlKEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	// EnvURLKEV sostituisce la URL del catalogo; esiste per i test.
	EnvURLKEV = "KEV_CHECK_URL"

	maxCatalogo  = 32 << 20 // il catalogo intero sta sotto i 2 MiB
	maxVoci      = 100000   // oggi circa 1500
	ttlDefault   = 360      // minuti
	ttlMassimo   = 1440
	vecchiaMax   = 7 * 24 * time.Hour // una copia scaduta si usa fino a qui se il download fallisce
	maxTestoKEV  = 500
	riferimentoK = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
)

type config struct {
	// Gravita' minima dei finding nel catalogo. Default critical.
	Severity string `json:"severity"`
	// TTL della copia in memoria, in minuti. Default 360, massimo 1440.
	CacheTTL int `json:"cache_ttl_minutes"`
	// TimeoutMs limita l'esecuzione. Default e massimo 120000.
	TimeoutMs int `json:"timeout_ms"`
}

type kevcheck struct{}

func (kevcheck) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "kev-check",
		Version:     "0.2.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Confronta le CVE dei finding in ingresso con il catalogo CISA KEV delle vulnerabilità sfruttate attivamente: quelle presenti salgono a critical, con date e azione richiesta. Da mettere dopo cve-lookup, osv-lookup o shodan-host. Nessuna chiave; passa a valle tutti i finding.",
		// net:public: scarica il catalogo KEV di CISA a URL fissa (KEV_CHECK_URL
		// serve ai test).
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "severity":{"type":"string","title":"Gravita' delle CVE nel KEV","enum":["critical","high","medium","low","info"],"default":"critical","description":"Gravita' minima: non abbassa mai quella in ingresso"},
    "cache_ttl_minutes":{"type":"integer","title":"Validita' della copia in memoria (minuti)","default":360,"minimum":1,"maximum":1440},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000,"minimum":1,"maximum":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: enrich.PortaFindings, Type: plugincontract.TypeFindings, Description: "Finding da arricchire (cve-lookup, shodan-host, osv-lookup)", Required: true},
		},
		Outputs: []plugincontract.Port{
			{Name: enrich.PortaFindings, Type: plugincontract.TypeFindings, Description: "Tutti i finding in ingresso, quelli nel KEV arricchiti. Assente se il catalogo non e' disponibile"},
			{Name: enrich.PortaToccati, Type: plugincontract.TypeFindings, Description: "Solo i finding nel KEV"},
			{Name: enrich.PortaNonControllati, Type: plugincontract.TypeFindings, Description: "I finding in ingresso invariati, quando il catalogo non e' disponibile"},
			{Name: enrich.PortaRisultato, Type: plugincontract.TypeAny, Description: "Una riga per CVE nel KEV"},
			{Name: enrich.PortaSommario, Type: plugincontract.TypeAny, Description: "Versione del catalogo, conteggi, avvisi"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"asset", "cve", "severity", "date_added", "due_date", "ransomware", "vendor", "product"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "CVE sfruttate attivamente fra quelle trovate",
				Description: "Dopo cve-lookup: le CVE presenti nel catalogo KEV salgono a critical e ricevono in evidence data di inserimento, scadenza CISA, uso in ransomware e azione richiesta. Tutti i finding passano a valle; nella tabella vedi solo quelli nel catalogo.",
				Config:      json.RawMessage(`{}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "kev-check", "epss-score", "markdown-report"},
			},
			{
				Title:       "Avviso urgente solo sulle CVE del KEV",
				Description: "La porta matched porta solo i finding nel catalogo: collegata ad alert e notify diventa un canale urgente separato, mentre findings prosegue con la lista completa verso il report. Qui le CVE del KEV salgono ad almeno high invece di critical.",
				Config:      json.RawMessage(`{"severity":"high"}`),
				Chain:       []string{"cve-lookup", "kev-check", "notify"},
			},
			{
				Title:       "Pacchetti vulnerabili sfruttati attivamente",
				Description: "Dopo osv-lookup vengono controllati i finding package-vuln la cui chiave finisce con un ID CVE (gli advisory GHSA o DSA passano invariati). Con un run ogni ora, cache_ttl_minutes a 720 evita di riscaricare il catalogo (circa 1,5 MB) a ogni esecuzione.",
				Config:      json.RawMessage(`{"cache_ttl_minutes":720,"timeout_ms":60000}`),
				Chain:       []string{"package-inventory", "osv-lookup", "kev-check", "markdown-report"},
			},
		},
	}
}

func main() { serve.Serve(kevcheck{}) }
