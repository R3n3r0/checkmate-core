package main

import (
	"encoding/json"
	"strings"
	"time"
)

// Dominio e' la parte della risposta RDAP che serve (RFC 9083 §5.3).
type Dominio struct {
	ObjectClassName string     `json:"objectClassName"`
	LDHName         string     `json:"ldhName"`
	Status          []string   `json:"status"`
	Events          []Evento   `json:"events"`
	Entities        []Entita   `json:"entities"`
	Nameservers     []NS       `json:"nameservers"`
	SecureDNS       *Sicurezza `json:"secureDNS"`
}

type Evento struct {
	Azione string `json:"eventAction"`
	Data   string `json:"eventDate"`
}

type Entita struct {
	Roles     []string          `json:"roles"`
	Handle    string            `json:"handle"`
	VCard     json.RawMessage   `json:"vcardArray"`
	PublicIDs []IdentificativoP `json:"publicIds"`
	Entities  []Entita          `json:"entities"`
}

type IdentificativoP struct {
	Tipo string `json:"type"`
	ID   string `json:"identifier"`
}

type NS struct {
	LDHName string `json:"ldhName"`
}

type Sicurezza struct {
	DelegationSigned *bool `json:"delegationSigned"`
	ZoneSigned       *bool `json:"zoneSigned"`
	DSData           []any `json:"dsData"`
}

// data ritorna la data dell'evento indicato.
func (d *Dominio) data(azione string) (time.Time, bool) {
	for _, e := range d.Events {
		if strings.EqualFold(e.Azione, azione) {
			if t, err := time.Parse(time.RFC3339, strings.TrimSpace(e.Data)); err == nil {
				return t.UTC(), true
			}
		}
	}
	return time.Time{}, false
}

// registrar cerca l'entita' con ruolo registrar, anche annidata.
func registrar(es []Entita, prof int) (nome, ianaID string, ok bool) {
	if prof > maxEntita {
		return "", "", false
	}
	for _, e := range es {
		for _, r := range e.Roles {
			if strings.EqualFold(r, "registrar") {
				nome = nomeVCard(e.VCard)
				if nome == "" {
					nome = e.Handle
				}
				for _, p := range e.PublicIDs {
					if strings.EqualFold(p.Tipo, "IANA Registrar ID") {
						ianaID = p.ID
					}
				}
				return tronca(nome, maxValore), tronca(ianaID, 20), true
			}
		}
		if n, id, ok := registrar(e.Entities, prof+1); ok {
			return n, id, true
		}
	}
	return "", "", false
}

// nomeVCard estrae "fn" da un jCard (RFC 7095): ["vcard", [[nome, {}, tipo, valore], ...]].
func nomeVCard(raw json.RawMessage) string {
	var v []any
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil || len(v) < 2 {
		return ""
	}
	proprieta, _ := v[1].([]any)
	for _, p := range proprieta {
		campi, _ := p.([]any)
		if len(campi) >= 4 {
			if n, _ := campi[0].(string); n == "fn" {
				s, _ := campi[3].(string)
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

// statoEPP converte uno stato RDAP ("client transfer prohibited") nella forma
// EPP ("clientTransferProhibited").
func statoEPP(s string) string {
	parole := strings.Fields(strings.ToLower(s))
	if len(parole) == 1 {
		return s // gia' in forma EPP, o un valore non standard
	}
	for i := 1; i < len(parole); i++ {
		parole[i] = strings.ToUpper(parole[i][:1]) + parole[i][1:]
	}
	return strings.Join(parole, "")
}

func compatto(s string) string { return strings.ToLower(strings.ReplaceAll(s, " ", "")) }
