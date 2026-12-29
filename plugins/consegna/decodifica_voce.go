package consegna

import (
	"encoding/json"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// Tetti ai campi testuali: il formato di destinazione (un ticket, un evento
// syslog) non deve diventare un deposito di megabyte.
const (
	maxAsset  = 255
	maxKind   = 100
	maxKey    = 255
	maxTitolo = 500
	maxProto  = 20
	maxData   = 64
	maxRif    = 20
	maxURLRif = 2048
	maxOwner  = 200
	maxTag    = 50
	maxTags   = 20
)

func decodificaVoce(m map[string]any) (Voce, bool) {
	b, err := json.Marshal(m)
	if err != nil {
		return Voce{}, false
	}
	var f plugincontract.Finding
	if err := json.Unmarshal(b, &f); err != nil {
		return Voce{}, false
	}
	f.Asset = Tronca(strings.TrimSpace(f.Asset), maxAsset)
	f.Kind = Tronca(strings.TrimSpace(f.Kind), maxKind)
	f.Key = Tronca(strings.TrimSpace(f.Key), maxKey)
	f.Title = Tronca(strings.TrimSpace(f.Title), maxTitolo)
	f.Protocol = Tronca(strings.TrimSpace(f.Protocol), maxProto)
	f.Severity = plugincontract.Severity(strings.ToLower(strings.TrimSpace(string(f.Severity))))
	if !f.Normalize() {
		return Voce{}, false
	}
	if f.Port < 0 || f.Port > 65535 {
		f.Port = 0
	}
	var rif []string
	for _, r := range f.References {
		r = strings.TrimSpace(r)
		if r == "" || len(r) > maxURLRif {
			continue
		}
		rif = append(rif, r)
		if len(rif) >= maxRif {
			break
		}
	}
	f.References = rif
	v := Voce{Finding: f, Impronta: f.Fingerprint()}
	if s, ok := m["first_seen"].(string); ok {
		v.FirstSeen = Tronca(Pulisci(s), maxData)
	}
	if s, ok := m["last_seen"].(string); ok {
		v.LastSeen = Tronca(Pulisci(s), maxData)
	}
	if s, ok := m["event"].(string); ok {
		switch s = strings.ToLower(strings.TrimSpace(s)); s {
		case EventoNuovo, EventoRisolto, EventoRiaperto, EventoCambiato:
			v.Evento = s
		}
	}
	if s, ok := m["owner"].(string); ok {
		v.Owner = Tronca(Pulisci(s), maxOwner)
	}
	if s, ok := m["criticality"].(string); ok {
		switch s = strings.ToLower(strings.TrimSpace(s)); s {
		case "low", "medium", "high", "critical":
			v.Criticality = s
		}
	}
	if tags, ok := m["tags"].([]any); ok {
		for _, t := range tags {
			s, ok := t.(string)
			if s = Tronca(Pulisci(s), maxTag); !ok || s == "" {
				continue
			}
			v.Tags = append(v.Tags, s)
			if len(v.Tags) >= maxTags {
				break
			}
		}
	}
	return v, true
}
