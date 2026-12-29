package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

type config struct {
	Fonti        []string `json:"sources"`
	AuthEnv      string   `json:"auth_key_env"`
	OTXEnv       string   `json:"otx_key_env"`
	AbuseIPDBEnv string   `json:"abuseipdb_key_env"`
	AbuseEta     int      `json:"abuseipdb_max_age_days"`
	// AbusePunteggio e' un puntatore: 0 e' un valore valido (ogni IP
	// segnalato almeno una volta).
	AbusePunteggio *int   `json:"abuseipdb_min_score,omitempty"`
	VTEnv          string `json:"virustotal_key_env"`
	VTPremium      bool   `json:"virustotal_premium"`
	VTMotori       int    `json:"virustotal_min_detections"`
	MaxAsset       int    `json:"max_assets"`
	TimeoutMs      int    `json:"timeout_ms"`
}

func (threatintel) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "threat-intel",
		Version:     "0.2.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Cerca IP pubblici e domini su abuse.ch (URLhaus, ThreatFox) e, se vuoi, AlienVault OTX, AbuseIPDB (reputazione degli IP) e VirusTotal (solo con chiave Premium): un tuo asset che compare lì è spesso compromesso. Chiavi per nome di variabile d'ambiente. Emette finding threat-intel.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "sources":{"type":"array","items":{"type":"string","enum":["urlhaus","threatfox","otx","abuseipdb","virustotal"]},"title":"Fonti","description":"Default urlhaus, threatfox, piu' otx, abuseipdb e virustotal se e' indicata la loro chiave"},
    "auth_key_env":{"type":"string","title":"Auth-Key abuse.ch da variabile d'ambiente","description":"Nome della variabile, es. THREAT_INTEL_ABUSECH_KEY. Obbligatoria per urlhaus e threatfox. Va elencata in PLUGIN_ENV_ALLOW"},
    "otx_key_env":{"type":"string","title":"Chiave OTX da variabile d'ambiente","description":"Nome della variabile, es. THREAT_INTEL_OTX_KEY. Va elencata in PLUGIN_ENV_ALLOW"},
    "abuseipdb_key_env":{"type":"string","title":"Chiave AbuseIPDB da variabile d'ambiente","description":"Nome della variabile, es. THREAT_INTEL_ABUSEIPDB_KEY. Solo IP: i domini non si mandano"},
    "abuseipdb_max_age_days":{"type":"integer","title":"Finestra AbuseIPDB (giorni)","default":90,"minimum":1,"maximum":365},
    "abuseipdb_min_score":{"type":"integer","title":"Punteggio AbuseIPDB minimo","default":25,"minimum":0,"maximum":100,"description":"abuseConfidenceScore da cui l'IP diventa un finding; da 75 e' high"},
    "virustotal_key_env":{"type":"string","title":"Chiave VirusTotal da variabile d'ambiente","description":"Solo una chiave Premium: la Public API non ammette l'uso aziendale"},
    "virustotal_premium":{"type":"boolean","title":"La chiave VirusTotal e' Premium","default":false,"description":"Obbligatorio con virustotal: dichiari che la chiave e' di un contratto Premium"},
    "virustotal_min_detections":{"type":"integer","title":"Motori VirusTotal minimi","default":2,"minimum":1,"maximum":20,"description":"Motori che dicono malicious perche' l'asset diventi un finding; da 5 e' high"},
    "max_assets":{"type":"integer","title":"Massimo asset","default":25,"minimum":1,"maximum":200},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000,"minimum":1,"maximum":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: enrich.PortaAsset, Type: plugincontract.TypeAny, Description: "IP o domini: stringa, lista, oggetti con host/ip/domain"},
			{Name: enrich.PortaFindings, Type: plugincontract.TypeFindings, Description: "Finding da cui prendere gli asset; passano a valle invariati"},
		},
		Outputs: []plugincontract.Port{
			{Name: enrich.PortaFindings, Type: plugincontract.TypeFindings, Description: "Finding in ingresso piu' i finding threat-intel. Assente se una fonte non ha risposto"},
			{Name: enrich.PortaToccati, Type: plugincontract.TypeFindings, Description: "Solo i finding threat-intel"},
			{Name: enrich.PortaNonControllati, Type: plugincontract.TypeFindings, Description: "I finding in ingresso invariati, quando il controllo e' incompleto"},
			{Name: enrich.PortaRisultato, Type: plugincontract.TypeAny, Description: "Una riga per asset e fonte"},
			{Name: enrich.PortaSommario, Type: plugincontract.TypeAny, Description: "Conteggi, fonti, avvisi"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"asset", "source", "status", "severity", "summary"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Host della scansione su URLhaus e ThreatFox",
				Description: "Prende gli host dai finding di una scansione e li cerca sulle due fonti di abuse.ch con la chiave nella variabile THREAT_INTEL_ABUSECH_KEY. Un host che distribuisce malware o fa da C&C apre un finding high, e la porta matched fa partire alert e notify.",
				Config:      json.RawMessage(`{"auth_key_env":"THREAT_INTEL_ABUSECH_KEY"}`),
				Chain:       []string{"nmap-scan", "threat-intel", "alert", "notify"},
			},
			{
				Title:       "Sottodomini anche su AlienVault OTX",
				Description: "Per ogni sottodominio trovato interroga URLhaus, ThreatFox e, poiché è indicata la sua chiave, anche OTX. Nella tabella vedi una riga per nome e fonte, con lo stato listed o clean e una sintesi di ciò che è stato trovato.",
				Config:      json.RawMessage(`{"auth_key_env":"THREAT_INTEL_ABUSECH_KEY","otx_key_env":"THREAT_INTEL_OTX_KEY"}`),
				Chain:       []string{"subdomain-enum", "threat-intel", "alert", "notify"},
			},
			{
				Title:       "Elenco di IP pubblici solo su OTX",
				Description: "Se non hai una chiave abuse.ch: un csv in modo table passa l'elenco degli IP in un colpo solo, cercati soltanto su AlienVault OTX, fino a 100 asset. I finding threat-intel finiscono in un report.",
				Config:      json.RawMessage(`{"sources":["otx"],"otx_key_env":"THREAT_INTEL_OTX_KEY","max_assets":100}`),
				Chain:       []string{"csv", "threat-intel", "markdown-report"},
			},
			{
				Title:       "Reputazione AbuseIPDB degli IP esposti",
				Description: "Gli IP pubblici trovati da nmap-scan si cercano su AbuseIPDB (segnalazioni degli ultimi 30 giorni) oltre che su URLhaus e ThreatFox. Un IP proprio con punteggio di abuso almeno 50 scansiona o attacca altri sistemi: risk-score lo mette in cima.",
				Config:      json.RawMessage(`{"auth_key_env":"THREAT_INTEL_ABUSECH_KEY","abuseipdb_key_env":"THREAT_INTEL_ABUSEIPDB_KEY","abuseipdb_max_age_days":30,"abuseipdb_min_score":50}`),
				Chain:       []string{"nmap-scan", "threat-intel", "risk-score", "notify"},
			},
		},
		// net:public: interroga solo abuse.ch, OTX, AbuseIPDB e VirusTotal a URL
		// fisse; secrets per le chiavi dai campi *_key_env.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectSecrets},
	}
}
