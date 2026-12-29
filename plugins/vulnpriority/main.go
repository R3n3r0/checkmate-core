// vuln-priority-intel decide la priorita' delle CVE trovate a monte con
// l'albero SSVC della CISA (Track, Track*, Attend, Act), per asset.
//
// I punti di decisione arrivano da tre fonti:
//   - CISA Vulnrichment (CC0): l'ADP della CISA nel record CVE JSON 5 porta
//     Exploitation, Automatable e Technical Impact. Un record si scarica per
//     CVE dal repository pubblico e resta in cache;
//   - il catalogo CISA KEV: una CVE nel catalogo e' sfruttata attivamente,
//     e knownRansomwareCampaignUse dice se e' usata in campagne ransomware;
//   - VulnCheck KEV (community, facoltativo): stesso significato, con piu'
//     CVE. Serve un token, indicato per nome di variabile d'ambiente, e le
//     condizioni d'uso chiedono l'attribuzione "Data: VulnCheck KEV", che
//     il plugin riporta in summary e nei finding. Si scarica il backup
//     giornaliero, non una richiesta per CVE.
//
// Mission & Well-being, il quarto punto, dipende dall'asset: viene dalla
// config (asset_mission, per pattern), dalla criticita' della pagina Asset o
// dal default mission_impact.
//
// Proprieta' dei finding: il nodo emette solo finding NUOVI di kind "ssvc",
// uno per asset e CVE (key la CVE), con le impronte dei finding d'origine in
// evidence.members; i membri non vengono riemessi. La gravita' viene dalla
// decisione (Act critical, Attend high, Track* medium, Track low) e non
// scende mai sotto quella dei membri. Se una fonte non risponde, findings
// manca e l'ingresso esce invariato su unchecked.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/findingkit"
)

const versione = "0.1.0"

// KindSSVC e' il kind dei finding derivati di questo plugin.
const KindSSVC = "ssvc"

type vulnpriority struct{}

func (vulnpriority) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "vuln-priority-intel",
		Version:     versione,
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Decide la priorità delle CVE trovate a monte con l'albero SSVC della CISA (Track, Track*, Attend, Act) per asset: punti SSVC da CISA Vulnrichment, sfruttamento e ransomware da CISA KEV e, con un token, VulnCheck KEV. Finding ssvc derivati; Act è critical, Attend high.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "min_decision":{"type":"string","title":"Decisione minima per un finding","enum":["track","track*","attend","act"],"default":"attend","description":"Le CVE sotto soglia restano nella tabella decisions ma non diventano finding ssvc"},
    "mission_impact":{"type":"string","title":"Mission & Well-being di default","enum":["low","medium","high"],"default":"medium","description":"Per gli asset senza pattern ne' criticita' nella pagina Asset"},
    "asset_mission":{"type":"string","title":"Mission & Well-being per asset","description":"es. *.prod.example.com=high, 10.20.*=low. Vince il pattern piu' specifico"},
    "use_asset_meta":{"type":"boolean","title":"Usa la criticita' della pagina Asset","default":true,"description":"critical e high diventano high, medium medium, low low"},
    "use_cisa_kev":{"type":"boolean","title":"Usa il catalogo CISA KEV","default":true},
    "vulncheck_token_env":{"type":"string","title":"Token VulnCheck da variabile d'ambiente","description":"Facoltativo, es. VULNCHECK_TOKEN (da elencare in PLUGIN_ENV_ALLOW). Attiva VulnCheck KEV, con attribuzione obbligatoria"},
    "expected_inputs":{"type":"integer","title":"Ingressi attesi","default":1,"minimum":0,"maximum":3,"description":"Sotto questo numero di ingressi arrivati il nodo non emette findings"},
    "max_cves":{"type":"integer","title":"Massimo CVE","default":500,"minimum":1,"maximum":5000,"description":"Oltre, il controllo non e' completo e l'ingresso esce su unchecked"},
    "cache_ttl_minutes":{"type":"integer","title":"Validita' della cache (minuti)","default":1440,"minimum":1,"maximum":2880},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000,"minimum":1,"maximum":120000}
  }
}`),
		Inputs:  findingkit.Ingressi("Finding con CVE (cve-lookup, osv-lookup, container-scan, nuclei-scan, shodan-host)"),
		Context: []string{plugincontract.ContextAssetMeta},
		Outputs: []plugincontract.Port{
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding ssvc derivati, uno per asset e CVE sopra min_decision. Assente se una fonte non risponde"},
			{Name: "decisions", Type: "prioritized", Description: "Una riga per asset e CVE con decisione, punti SSVC, KEV e ransomware, dalla piu' urgente"},
			{Name: enrich.PortaToccati, Type: plugincontract.TypeFindings, Description: "I finding d'origine delle CVE sopra soglia, con evidence.ssvc"},
			{Name: enrich.PortaNonControllati, Type: plugincontract.TypeFindings, Description: "I finding in ingresso invariati, quando una fonte non risponde"},
			{Name: enrich.PortaSommario, Type: plugincontract.TypeAny, Description: "Conteggi per decisione, stato delle fonti, avvisi e attribuzioni"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"decision", "severity", "asset", "cve", "exploitation", "automatable", "technical_impact", "mission", "ransomware"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Priorità SSVC delle CVE trovate da nmap",
				Description: "Dopo cve-lookup: ogni CVE riceve la decisione SSVC della CISA per l'asset. Act e Attend diventano finding ssvc, che finding-filter tiene sopra high e notify manda in reperibilità.",
				Config:      json.RawMessage(`{}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "vuln-priority-intel", "finding-filter", "notify"},
			},
			{
				Title:       "Produzione a impatto alto, con VulnCheck KEV",
				Description: "Gli host di produzione hanno Mission & Well-being high, quelli di laboratorio low; il token VulnCheck in VULNCHECK_TOKEN aggiunge le CVE sfruttate che la CISA non ha ancora nel KEV. I dati VulnCheck portano l'attribuzione richiesta.",
				Config:      json.RawMessage(`{"asset_mission":"*.prod.example.com=high, *.lab.example.com=low","vulncheck_token_env":"VULNCHECK_TOKEN","min_decision":"attend"}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "vuln-priority-intel", "risk-score", "remediation-advisor"},
			},
			{
				Title:       "Dipendenze di un'applicazione: anche Track*",
				Description: "Dopo lockfile-inventory e osv-lookup, le vulnerabilità dei pacchetti con una CVE ricevono la decisione SSVC; con min_decision track* anche le CVE da seguire da vicino diventano finding. Due rami, osv-lookup su findings e container-scan su findings_b, entrambi attesi.",
				Config:      json.RawMessage(`{"min_decision":"track*","expected_inputs":2,"mission_impact":"high"}`),
				Chain:       []string{"lockfile-inventory", "osv-lookup", "vuln-priority-intel", "markdown-report"},
			},
		},
		// net:public: legge solo CISA Vulnrichment, CISA KEV e VulnCheck a URL
		// fisse; secrets per vulncheck_token_env. I metadati asset_meta li dà
		// l'host per gli host degli ingressi: non sono dati di altri workflow.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectSecrets},
	}
}

func main() { serve.Serve(vulnpriority{}) }
