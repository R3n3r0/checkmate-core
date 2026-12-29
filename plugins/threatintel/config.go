package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

type opzioni struct {
	urlhaus, threatfox, otx, abuseipdb, vt bool
	chiaveAbuse, chiaveOTX                 string
	chiaveAbuseIPDB, chiaveVT              string
	abuseEta, abusePunteggio, vtMotori     int
	max                                    int
	timeout                                time.Duration
}

func leggiConfig(raw json.RawMessage) (opzioni, error) {
	var cfg config
	var o opzioni
	if err := enrich.LeggiConfig(raw, &cfg); err != nil {
		return o, err
	}
	fonti := cfg.Fonti
	if fonti == nil {
		fonti = []string{"urlhaus", "threatfox"}
		if strings.TrimSpace(cfg.OTXEnv) != "" {
			fonti = append(fonti, "otx")
		}
		if strings.TrimSpace(cfg.AbuseIPDBEnv) != "" {
			fonti = append(fonti, "abuseipdb")
		}
		if strings.TrimSpace(cfg.VTEnv) != "" {
			fonti = append(fonti, "virustotal")
		}
	}
	for _, f := range fonti {
		switch strings.ToLower(strings.TrimSpace(f)) {
		case "urlhaus":
			o.urlhaus = true
		case "threatfox":
			o.threatfox = true
		case "otx":
			o.otx = true
		case "abuseipdb":
			o.abuseipdb = true
		case "virustotal":
			o.vt = true
		case "":
		default:
			return o, fmt.Errorf("sources: fonte %q sconosciuta (urlhaus, threatfox, otx, abuseipdb, virustotal)", enrich.Tronca(f, 30))
		}
	}
	if !o.urlhaus && !o.threatfox && !o.otx && !o.abuseipdb && !o.vt {
		return o, fmt.Errorf("sources: nessuna fonte selezionata")
	}
	var err error
	if o.urlhaus || o.threatfox {
		if o.chiaveAbuse, err = enrich.Chiave("auth_key_env", cfg.AuthEnv, true); err != nil {
			return o, fmt.Errorf("%v (URLhaus e ThreatFox richiedono un Auth-Key di abuse.ch)", err)
		}
	}
	if o.otx {
		if o.chiaveOTX, err = enrich.Chiave("otx_key_env", cfg.OTXEnv, true); err != nil {
			return o, err
		}
	}
	// I parametri di una fonte non scelta sono quasi sempre un refuso: si
	// rifiutano invece di ignorarli.
	if !o.abuseipdb && (cfg.AbuseEta != 0 || cfg.AbusePunteggio != nil) {
		return o, fmt.Errorf("abuseipdb_max_age_days e abuseipdb_min_score valgono solo con la fonte abuseipdb")
	}
	if !o.vt && (cfg.VTPremium || cfg.VTMotori != 0) {
		return o, fmt.Errorf("virustotal_premium e virustotal_min_detections valgono solo con la fonte virustotal")
	}
	if o.abuseipdb {
		if o.chiaveAbuseIPDB, err = enrich.Chiave("abuseipdb_key_env", cfg.AbuseIPDBEnv, true); err != nil {
			return o, err
		}
		if o.abuseEta, err = enrich.Intervallo("abuseipdb_max_age_days", cfg.AbuseEta, abuseEtaDefault, 1, abuseEtaMassima); err != nil {
			return o, err
		}
		o.abusePunteggio = abusePunteggioDefault
		if cfg.AbusePunteggio != nil {
			if *cfg.AbusePunteggio < 0 || *cfg.AbusePunteggio > 100 {
				return o, fmt.Errorf("abuseipdb_min_score %d fuori scala (0-100)", *cfg.AbusePunteggio)
			}
			o.abusePunteggio = *cfg.AbusePunteggio
		}
	}
	if o.vt {
		// Prima la dichiarazione, poi la chiave: l'errore spiega il vincolo
		// anche a chi non ha ancora impostato la variabile.
		if !cfg.VTPremium {
			return o, fmt.Errorf("virustotal richiede una chiave Premium: i termini della Public API ne vietano l'uso aziendale. Se la chiave e' Premium, imposta virustotal_premium a true")
		}
		if o.chiaveVT, err = enrich.Chiave("virustotal_key_env", cfg.VTEnv, true); err != nil {
			return o, err
		}
		if o.vtMotori, err = enrich.Intervallo("virustotal_min_detections", cfg.VTMotori, vtMotoriDefault, 1, vtMotoriMassimo); err != nil {
			return o, err
		}
	}
	if o.max, err = enrich.Intervallo("max_assets", cfg.MaxAsset, maxAssetDefault, 1, maxAssetMassimo); err != nil {
		return o, err
	}
	if o.timeout, err = enrich.Timeout(cfg.TimeoutMs); err != nil {
		return o, err
	}
	return o, nil
}
