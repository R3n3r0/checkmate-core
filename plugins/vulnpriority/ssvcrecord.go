package main

import (
	"encoding/json"
	"strings"

	"go-va-continous-scanner/plugins/enrich"
)

// PuntiDaRecord estrae i punti SSVC dell'ADP della CISA da un record CVE
// JSON 5. Ritorna nil se il record non li ha, con un avviso se c'e' una
// metrica SSVC ma non e' interpretabile.
func PuntiDaRecord(corpo []byte) (*PuntiSSVC, string) {
	var rec struct {
		Containers struct {
			ADP []struct {
				Provider struct {
					Nome string `json:"shortName"`
				} `json:"providerMetadata"`
				Metriche []struct {
					Altro struct {
						Tipo      string `json:"type"`
						Contenuto struct {
							Versione string              `json:"version"`
							Data     string              `json:"timestamp"`
							Opzioni  []map[string]string `json:"options"`
						} `json:"content"`
					} `json:"other"`
				} `json:"metrics"`
			} `json:"adp"`
		} `json:"containers"`
	}
	if json.Unmarshal(corpo, &rec) != nil {
		return nil, "record non interpretabile"
	}
	for _, a := range rec.Containers.ADP {
		if !strings.EqualFold(a.Provider.Nome, "CISA-ADP") {
			continue
		}
		for _, m := range a.Metriche {
			if !strings.EqualFold(m.Altro.Tipo, "ssvc") {
				continue
			}
			p := &PuntiSSVC{Versione: enrich.Tronca(m.Altro.Contenuto.Versione, 20), Data: enrich.Tronca(m.Altro.Contenuto.Data, 40)}
			for _, o := range m.Altro.Contenuto.Opzioni {
				for k, v := range o {
					campo := strings.ToLower(strings.TrimSpace(k))
					val, ok := normalizzaPunto(campo, v)
					if !ok {
						continue
					}
					switch campo {
					case "exploitation":
						p.Exploitation = val
					case "automatable":
						p.Automatable = val
					case "technical impact":
						p.TechnicalImpact = val
					}
				}
			}
			if p.Exploitation == "" || p.Automatable == "" || p.TechnicalImpact == "" {
				return nil, "metrica SSVC incompleta"
			}
			return p, ""
		}
	}
	return nil, ""
}
