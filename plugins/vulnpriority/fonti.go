package main

import "time"

// URL delle fonti. Le variabili Env* le sostituiscono e esistono per i test:
// non sono nella config del nodo, dove permetterebbero di mandare le CVE (e
// il token VulnCheck) a un server qualunque.
const (
	urlVulnrichment = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop"
	urlKEV          = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	urlVulnCheck    = "https://api.vulncheck.com"

	EnvURLVulnrichment = "VULN_PRIORITY_INTEL_VULNRICHMENT_URL"
	EnvURLKEV          = "VULN_PRIORITY_INTEL_KEV_URL"
	EnvURLVulnCheck    = "VULN_PRIORITY_INTEL_VULNCHECK_URL"
)

const (
	// maxRecordCVE e' il tetto a un record CVE JSON 5 di Vulnrichment: i
	// piu' grandi stanno sotto i 200 KiB.
	maxRecordCVE = 2 << 20
	// maxCatalogoKEV e maxVociKEV come in kev-check.
	maxCatalogoKEV = 32 << 20
	maxVociKEV     = 100000
	// maxIndiceVC e' il tetto alla risposta che indica il backup VulnCheck;
	// maxZipVC e maxJSONVC all'archivio e al JSON che contiene (oggi pochi
	// MiB). Oltre, il backup si rifiuta: un archivio che si espande a
	// dismisura non deve riempire la memoria.
	maxIndiceVC = 256 << 10
	maxZipVC    = 64 << 20
	maxJSONVC   = 256 << 20
	maxVociVC   = 200000
	// vecchiaMax: una copia dei cataloghi scaduta si usa fino a qui se
	// l'aggiornamento fallisce.
	vecchiaMax = 7 * 24 * time.Hour
	// maxCacheADP e' il numero di record Vulnrichment tenuti in memoria.
	maxCacheADP = 50000
	// concorrenzaADP sono i download di Vulnrichment in parallelo.
	concorrenzaADP = 6

	// AttribuzioneVulnCheck e' la dicitura che le condizioni d'uso di
	// VulnCheck KEV (community) richiedono accanto ai dati.
	AttribuzioneVulnCheck = "Data: VulnCheck KEV (https://vulncheck.com/kev)"
	riferimentoVulnCheck  = "https://vulncheck.com/kev"
	riferimentoKEV        = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
	riferimentoSSVC       = "https://www.cisa.gov/ssvc"
)

var adesso = time.Now
