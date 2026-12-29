package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/xform"
)

// obiettivo e' un servizio a cui attribuire le CVE di un CPE.
type obiettivo struct {
	Asset      string
	Porta      int
	Protocollo string
	Prodotto   string
	Versione   string
}

// Raccolta e' l'insieme dei CPE da interrogare, nell'ordine di arrivo.
type Raccolta struct {
	Ordine   []string
	Bersagli map[string][]obiettivo
	Saltati  []string // righe senza un CPE utilizzabile
}

func (r *Raccolta) aggiungi(c CPE, o obiettivo) {
	s := c.String()
	if _, ok := r.Bersagli[s]; !ok {
		r.Ordine = append(r.Ordine, s)
	}
	for _, x := range r.Bersagli[s] {
		if x.Asset == o.Asset && x.Porta == o.Porta && x.Protocollo == o.Protocollo {
			return
		}
	}
	r.Bersagli[s] = append(r.Bersagli[s], o)
}

// Raccogli estrae i CPE dal dato in ingresso e dalla config.
func Raccogli(cfg config, dati map[string]any) (*Raccolta, error) {
	r := &Raccolta{Bersagli: map[string][]obiettivo{}}
	hostCfg := strings.TrimSpace(cfg.Host)

	if v, ok := xform.SoloValore(dati, "services"); ok && v != nil {
		// Si passa da JSON: nel runtime .so i dati arrivano con i tipi Go del
		// plugin a monte ([]map[string]any, []string), via subprocess come
		// []any. Cosi' la forma e' una sola.
		var generico any
		b, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("dato in ingresso non serializzabile")
		}
		json.Unmarshal(b, &generico)

		host := hostCfg
		var righe []any
		switch t := generico.(type) {
		case map[string]any:
			// Il result di nmap-scan: host e services.
			if h, ok := t["host"].(string); ok && strings.TrimSpace(h) != "" && host == "" {
				host = strings.TrimSpace(h)
			}
			if s, ok := t["services"].([]any); ok {
				righe = s
			} else {
				righe = []any{t}
			}
		case []any:
			righe = t
		case string:
			for _, p := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' }) {
				righe = append(righe, p)
			}
		default:
			return nil, fmt.Errorf("dato in ingresso non riconosciuto: attesi i servizi di nmap-scan o una lista di CPE")
		}
		if len(righe) > maxRigheIngresso {
			return nil, fmt.Errorf("troppe righe in ingresso (%d, massimo %d)", len(righe), maxRigheIngresso)
		}
		for i, riga := range righe {
			if err := r.riga(riga, host, i); err != nil {
				return nil, err
			}
		}
	}

	for _, s := range cfg.CPEs {
		if strings.TrimSpace(s) == "" {
			continue
		}
		if err := r.riga(s, hostCfg, -1); err != nil {
			return nil, err
		}
	}
	return r, nil
}
