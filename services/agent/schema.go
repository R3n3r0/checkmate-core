package agent

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"go-va-continous-scanner/services/policy"
)

// schemaPlugin è il sottoinsieme di JSON Schema che serve qui.
type schemaPlugin struct {
	Properties map[string]map[string]any `json:"properties"`
	Required   []string                  `json:"required"`
}

// proprietaStrumento è una proprietà dello schema esposta al modello.
type proprietaStrumento struct {
	Nome      string
	Bersaglio bool
	Tipo      string
	// Dichiarati sono i campi annotati con x-target dentro la proprietà, lei
	// compresa, con il loro tipo (policy.BersaglioDi): contano come bersagli
	// anche negli oggetti annidati.
	Dichiarati map[string]string
}

// campiDichiarati sono i campi con x-target nello schema della proprietà k,
// con il tipo dichiarato.
func campiDichiarati(k string, p map[string]any) map[string]string {
	raw, err := json.Marshal(map[string]any{"properties": map[string]any{k: p}})
	if err != nil {
		return nil
	}
	return policy.CampiDichiarati(raw)
}

// campiSchema sono le parole chiave di JSON Schema copiate nello schema del
// tool. Il resto (title, x-ui, format, placeholder) serve alla console, non
// al modello.
var campiSchema = []string{"type", "description", "enum", "default", "minimum", "maximum", "minItems", "maxItems", "maxLength"}

// pulisciSchema copia una proprietà tenendo solo le parole chiave note,
// ricorsivamente per items e properties.
func pulisciSchema(p map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range campiSchema {
		if v, ok := p[k]; ok {
			out[k] = v
		}
	}
	if t, ok := p["title"].(string); ok && t != "" {
		if d, _ := out["description"].(string); d != "" {
			out["description"] = t + ": " + d
		} else {
			out["description"] = t
		}
	}
	if it, ok := p["items"].(map[string]any); ok {
		out["items"] = pulisciSchema(it)
	}
	if props, ok := p["properties"].(map[string]any); ok {
		pp := map[string]any{}
		for k, v := range props {
			if m, ok := v.(map[string]any); ok && !isChiaveBloccata(k) {
				pp[k] = pulisciSchema(m)
			}
		}
		out["properties"] = pp
	}
	return out
}

// schemaStrumento converte il config_schema del plugin nello schema dei
// parametri del tool: niente proprietà bloccate, additionalProperties false,
// e sulle proprietà-bersaglio l'avviso del perimetro.
func schemaStrumento(raw json.RawMessage, perimetro string) (map[string]any, []proprietaStrumento, error) {
	var s schemaPlugin
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, nil, fmt.Errorf("config_schema non valido: %w", err)
		}
	}
	nomi := make([]string, 0, len(s.Properties))
	for k := range s.Properties {
		nomi = append(nomi, k)
	}
	sort.Strings(nomi)

	props := map[string]any{}
	var elenco []proprietaStrumento
	for _, k := range nomi {
		if isChiaveBloccata(k) {
			continue
		}
		p := pulisciSchema(s.Properties[k])
		dichiarati := campiDichiarati(k, s.Properties[k])
		_, dichiarato := dichiarati[k]
		bersaglio := policy.CampoBersaglio(k) || dichiarato
		if bersaglio {
			d, _ := p["description"].(string)
			p["description"] = strings.TrimSpace(d + " Deve indicare SOLO destinazioni autorizzate: " + perimetro + ".")
		}
		tipo, _ := p["type"].(string)
		props[k] = p
		elenco = append(elenco, proprietaStrumento{Nome: k, Bersaglio: bersaglio, Tipo: tipo, Dichiarati: dichiarati})
	}
	var req []string
	for _, r := range s.Required {
		if _, ok := props[r]; ok {
			req = append(req, r)
		}
	}
	out := map[string]any{
		"type":                 "object",
		"properties":           props,
		"additionalProperties": false,
	}
	if len(req) > 0 {
		out["required"] = req
	}
	return out, elenco, nil
}
