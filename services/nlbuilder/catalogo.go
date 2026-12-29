package nlbuilder

import (
	"encoding/json"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// Limiti del catalogo mandato al modello: deve stare nel contesto di un
// modello piccolo anche con un centinaio di plugin.
const (
	maxDescrizionePlugin = 240
	maxDescrizioneCampo  = 90
	maxCampiConfig       = 25
	maxEnum              = 12
	maxEsempioConfig     = 300
	// maxCatalogoByte è il tetto del catalogo serializzato: oltre, le
	// descrizioni si accorciano e gli esempi spariscono.
	maxCatalogoByte = 160 << 10
)

// voceCatalogo è un plugin come lo vede il modello: id, porte tipizzate e
// campi della config, niente di più.
type voceCatalogo struct {
	ID          string            `json:"id"`
	Categoria   string            `json:"category"`
	Descrizione string            `json:"description"`
	Ingressi    []portaCatalogo   `json:"inputs,omitempty"`
	Uscite      []portaCatalogo   `json:"outputs,omitempty"`
	Config      map[string]string `json:"config,omitempty"`
	Esempio     string            `json:"example_config,omitempty"`
}

type portaCatalogo struct {
	Nome         string `json:"name"`
	Tipo         string `json:"type"`
	Obbligatorio bool   `json:"required,omitempty"`
}

// escluso dice se un plugin resta fuori dal catalogo del costruttore: i
// plugin di exploit non si propongono mai, li aggiunge a mano chi ne ha
// l'autorizzazione.
func escluso(e pluginhost.Entry) bool {
	return e.Manifest.Category == plugincontract.CategoryExploit
}

// catalogo compone l'elenco dei plugin installati per il modello, in ordine
// di ID, e l'elenco degli ID ammessi (l'enum dello schema).
func catalogo(voci []pluginhost.Entry) ([]voceCatalogo, []string) {
	out := make([]voceCatalogo, 0, len(voci))
	for _, e := range voci {
		if escluso(e) || e.ID == "" {
			continue
		}
		m := e.Manifest
		v := voceCatalogo{
			ID:          e.ID,
			Categoria:   string(m.Category),
			Descrizione: tronca(m.Description, maxDescrizionePlugin),
			Config:      campiConfig(m.ConfigSchema),
		}
		for _, p := range m.Inputs {
			v.Ingressi = append(v.Ingressi, portaCatalogo{Nome: p.Name, Tipo: p.Type, Obbligatorio: p.Required})
		}
		for _, p := range m.Outputs {
			v.Uscite = append(v.Uscite, portaCatalogo{Nome: p.Name, Tipo: p.Type})
		}
		if len(m.Examples) > 0 && len(m.Examples[0].Config) <= maxEsempioConfig {
			v.Esempio = string(m.Examples[0].Config)
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })

	// Oltre il tetto si tolgono prima gli esempi, poi si accorciano le
	// descrizioni: le porte e i campi restano, servono a validare.
	if dimensione(out) > maxCatalogoByte {
		for i := range out {
			out[i].Esempio = ""
		}
	}
	if dimensione(out) > maxCatalogoByte {
		for i := range out {
			out[i].Descrizione = tronca(out[i].Descrizione, 80)
			for k, d := range out[i].Config {
				out[i].Config[k] = tronca(d, 30)
			}
		}
	}
	ids := make([]string, len(out))
	for i, v := range out {
		ids[i] = v.ID
	}
	return out, ids
}

func dimensione(v []voceCatalogo) int {
	b, _ := json.Marshal(v)
	return len(b)
}

// campiConfig riassume lo schema della config in campo → "tipo, valori,
// obbligatorio: descrizione". Uno schema illeggibile dà una mappa vuota: il
// modello lascerà la config vuota e il validatore lo dirà.
func campiConfig(raw json.RawMessage) map[string]string {
	var s struct {
		Properties map[string]struct {
			Type        any    `json:"type"`
			Enum        []any  `json:"enum"`
			Description string `json:"description"`
			Title       string `json:"title"`
			Default     any    `json:"default"`
			Items       *struct {
				Type any `json:"type"`
			} `json:"items"`
		} `json:"properties"`
		Required []string `json:"required"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil || len(s.Properties) == 0 {
		return nil
	}
	obbl := map[string]bool{}
	for _, r := range s.Required {
		obbl[r] = true
	}
	nomi := make([]string, 0, len(s.Properties))
	for n := range s.Properties {
		nomi = append(nomi, n)
	}
	sort.Strings(nomi)
	if len(nomi) > maxCampiConfig {
		nomi = nomi[:maxCampiConfig]
	}
	out := make(map[string]string, len(nomi))
	for _, n := range nomi {
		p := s.Properties[n]
		var b strings.Builder
		b.WriteString(tipoTesto(p.Type))
		if p.Items != nil {
			b.WriteString(" di " + tipoTesto(p.Items.Type))
		}
		if len(p.Enum) > 0 {
			vals := make([]string, 0, min(len(p.Enum), maxEnum))
			for i, e := range p.Enum {
				if i == maxEnum {
					break
				}
				bb, _ := json.Marshal(e)
				vals = append(vals, string(bb))
			}
			b.WriteString(" in " + strings.Join(vals, "|"))
		}
		if obbl[n] {
			b.WriteString(", obbligatorio")
		}
		if p.Default != nil {
			bb, _ := json.Marshal(p.Default)
			if len(bb) <= 40 {
				b.WriteString(", default " + string(bb))
			}
		}
		d := p.Description
		if d == "" {
			d = p.Title
		}
		if d != "" {
			b.WriteString(": " + tronca(d, maxDescrizioneCampo))
		}
		out[n] = b.String()
	}
	return out
}

func tipoTesto(t any) string {
	switch v := t.(type) {
	case string:
		return v
	case []any:
		parti := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				parti = append(parti, s)
			}
		}
		return strings.Join(parti, "|")
	}
	return "any"
}
