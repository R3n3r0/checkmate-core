// threat-intel cerca gli asset (IP pubblici e domini) nelle fonti di threat
// intelligence:
//
//   - abuse.ch URLhaus (host lookup, POST /v1/host/): URL di distribuzione
//     malware osservate sull'host;
//   - abuse.ch ThreatFox (search_ioc): IOC di C&C, payload delivery, ecc.;
//   - AlienVault OTX (facoltativo, /api/v1/indicators/<tipo>/<valore>/general):
//     pulse che citano l'indicatore;
//   - AbuseIPDB (facoltativo, GET /api/v2/check): reputazione degli IP dalle
//     segnalazioni di abuso (scansioni, brute force, spam). Solo IP: i
//     domini non si mandano. E' il "reputation-intel" della roadmap, fatto
//     provider di threat-intel e non plugin a parte, per non duplicare
//     ingressi, uscite e regole di proprieta';
//   - VirusTotal (facoltativo, /api/v3/ip_addresses e /api/v3/domains): i
//     verdetti dei motori antivirus e di URL scanning. Solo con una chiave
//     Premium: i termini della Public API ne vietano l'uso in prodotti e
//     servizi commerciali e in flussi aziendali, e l'operatore lo dichiara
//     con virustotal_premium (il plugin non puo' verificarlo da se').
//
// Dal 2024-2025 entrambe le API di abuse.ch richiedono l'header Auth-Key
// (https://auth.abuse.ch/): la chiave si indica per NOME di variabile
// d'ambiente in auth_key_env, quelle di OTX, AbuseIPDB e VirusTotal in
// otx_key_env, abuseipdb_key_env e virustotal_key_env; l'operatore le elenca
// in PLUGIN_ENV_ALLOW.
//
// Finding: kind "threat-intel", key "<fonte>/<tipo di indicatore>"
// (urlhaus/ip, threatfox/domain, otx/ip, abuseipdb/ip, virustotal/domain...).
// High quando l'asset e' un host di malware, un C&C noto, un IP con
// punteggio di abuso alto o un asset segnalato da molti motori. I finding in ingresso passano a valle invariati;
// se una fonte non risponde per anche un solo asset l'uscita findings manca
// (vedi plugins/enrich).
package main

import (
	"time"

	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/enrich"
)

const (
	urlURLhaus   = "https://urlhaus-api.abuse.ch/v1"
	urlThreatFox = "https://threatfox-api.abuse.ch/api/v1"
	urlOTX       = "https://otx.alienvault.com/api/v1"
	urlAbuseIPDB = "https://api.abuseipdb.com/api/v2"
	urlVT        = "https://www.virustotal.com/api/v3"
	// Le variabili sostituiscono le URL delle fonti; esistono per i test.
	EnvURLURLhaus   = "THREAT_INTEL_URLHAUS_URL"
	EnvURLThreatFox = "THREAT_INTEL_THREATFOX_URL"
	EnvURLOTX       = "THREAT_INTEL_OTX_URL"
	EnvURLAbuseIPDB = "THREAT_INTEL_ABUSEIPDB_URL"
	EnvURLVT        = "THREAT_INTEL_VIRUSTOTAL_URL"

	kind            = "threat-intel"
	maxRisposta     = 4 << 20
	maxAssetDefault = 25
	maxAssetMassimo = 200
	maxCampioni     = 5
	maxEtichette    = 20

	// AbuseIPDB: finestra delle segnalazioni e punteggio minimo
	// (abuseConfidenceScore, 0-100) perche' un IP diventi un finding.
	abuseEtaDefault       = 90
	abuseEtaMassima       = 365
	abusePunteggioDefault = 25
	abusePunteggioAlto    = 75
	// VirusTotal: motori che devono dire "malicious" perche' l'asset
	// diventi un finding; da vtMotoriAlto in su il finding e' high.
	vtMotoriDefault = 2
	vtMotoriMassimo = 20
	vtMotoriAlto    = 5
)

// Limiti condivisi fra le esecuzioni del processo. abuse.ch e OTX non
// pubblicano numeri stretti per le chiavi gratuite: 2 richieste al secondo
// per fornitore sono prudenti.
var (
	limiteAbuse = &enrich.Limitatore{Max: 2, Finestra: time.Second}
	limiteOTX   = &enrich.Limitatore{Max: 2, Finestra: time.Second}
	// AbuseIPDB gratuito: 1000 check al giorno; VirusTotal Premium ha quote
	// per contratto. Lo stesso passo prudente.
	limiteAbuseIPDB = &enrich.Limitatore{Max: 2, Finestra: time.Second}
	limiteVT        = &enrich.Limitatore{Max: 2, Finestra: time.Second}
)

type threatintel struct{}

func main() { serve.Serve(threatintel{}) }
