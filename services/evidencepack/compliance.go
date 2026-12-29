package evidencepack

import (
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/plugincontract"
)

// Limiti della lettura dell'ingresso compliance.
const (
	maxControlliIngresso = 500
	maxTestoIngresso     = 300
)

// controlloIngresso è un controllo non soddisfatto nel report di
// compliance-map.
type controlloIngresso struct {
	ID       string
	Titolo   string
	Finding  int
	Asset    int
	Gravita  string
	Kinds    []string
	Presente bool
}

// ingressoCompliance è la parte del report di compliance-map che riguarda
// il framework del pacchetto.
type ingressoCompliance struct {
	Controlli map[string]*controlloIngresso
}

// leggiCompliance estrae dal report di compliance-map i controlli del
// framework. Il dato arriva da un nodo a monte: si legge con tetti e si
// ignora quello che non torna. nil (con un avviso se il dato c'era) quando
// il report non c'è o non copre il framework.
func leggiCompliance(v any, framework string) (*ingressoCompliance, string) {
	if v == nil {
		return nil, ""
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, "ingresso compliance ignorato: atteso il report di compliance-map"
	}
	fws, _ := m["frameworks"].([]any)
	for _, x := range fws {
		fw, _ := x.(map[string]any)
		if id, _ := fw["framework"].(string); id != framework {
			continue
		}
		out := &ingressoCompliance{Controlli: map[string]*controlloIngresso{}}
		cs, _ := fw["controls"].([]any)
		for i, y := range cs {
			if i == maxControlliIngresso {
				break
			}
			c, _ := y.(map[string]any)
			id, _ := c["id"].(string)
			id = troncato(pulisciRiga(id), 40)
			if id == "" {
				continue
			}
			ci := &controlloIngresso{ID: id, Presente: true,
				Titolo:  troncato(pulisciRiga(stringa(c["title"])), maxTestoIngresso),
				Finding: intero(c["findings"]), Asset: intero(c["assets"]),
				Gravita: gravita(stringa(c["max_severity"]))}
			if ks, ok := c["kinds"].([]any); ok {
				for j, k := range ks {
					if j == 20 {
						break
					}
					if s := troncato(pulisciRiga(stringa(k)), 60); s != "" {
						ci.Kinds = append(ci.Kinds, s)
					}
				}
			}
			out.Controlli[id] = ci
		}
		return out, ""
	}
	return nil, fmt.Sprintf("il report di compliance-map in ingresso non copre %s: stato dei controlli dallo storico", framework)
}

func stringa(v any) string {
	s, _ := v.(string)
	return s
}

func intero(v any) int {
	switch n := v.(type) {
	case float64:
		if n >= 0 && n < 1e9 {
			return int(n)
		}
	case json.Number:
		if i, err := n.Int64(); err == nil && i >= 0 && i < 1e9 {
			return int(i)
		}
	case int:
		return max(n, 0)
	}
	return 0
}

func gravita(s string) string {
	if sev := plugincontract.Severity(strings.ToLower(strings.TrimSpace(s))); sev.Valid() {
		return string(sev)
	}
	return ""
}

// aggiungiCompliance somma un finding compliance aperto al suo controllo.
// Con granularity asset compliance-map emette un finding per controllo e
// host: i conteggi si sommano, gli asset si contano.
func (d *dati) aggiungiCompliance(id string, f dto.FindingDTO) {
	c := d.storicoCompliance[id]
	if c == nil {
		c = &controlloIngresso{ID: id, Presente: true}
		d.storicoCompliance[id] = c
	}
	if t, ok := f.Evidence["control_title"].(string); ok && c.Titolo == "" {
		c.Titolo = troncato(pulisciRiga(t), maxTestoIngresso)
	}
	n := intero(f.Evidence["findings"])
	c.Finding += max(n, 1)
	if a := intero(f.Evidence["asset_count"]); a > 0 && f.Host == "" {
		c.Asset += a
	} else {
		c.Asset++
	}
	if plugincontract.Severity(f.Severity).Rank() > plugincontract.Severity(c.Gravita).Rank() {
		c.Gravita = f.Severity
	}
}
