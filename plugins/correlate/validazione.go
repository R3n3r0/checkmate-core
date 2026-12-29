package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"go-va-continous-scanner/plugins/findingkit"
)

//go:embed rules.json
var regoleIncluse []byte

// Limiti delle regole scritte dall'utente.
const (
	maxRegoleUtente  = 50
	maxCondizioni    = 20
	maxPattern       = 30
	maxLungPattern   = 200
	maxCampiEvidenza = 10
	maxPorte         = 100
)

var nomeValido = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func caricaIncluse() ([]Regola, error) {
	var rs []Regola
	if err := json.Unmarshal(regoleIncluse, &rs); err != nil {
		return nil, fmt.Errorf("regole incluse non valide: %w", err)
	}
	for i := range rs {
		if err := rs[i].prepara(); err != nil {
			return nil, fmt.Errorf("regola inclusa %q: %w", rs[i].Name, err)
		}
	}
	return rs, nil
}

// prepara valida la regola e ne compila le condizioni sulle evidenze.
func (r *Regola) prepara() error {
	if !nomeValido.MatchString(r.Name) {
		return fmt.Errorf("name %q non valido: minuscole, cifre e trattini, al massimo 63 caratteri", r.Name)
	}
	if strings.TrimSpace(r.Title) == "" || len(r.Title) > 200 {
		return fmt.Errorf("title obbligatorio, al massimo 200 caratteri")
	}
	if len(r.Detail) > 2000 {
		return fmt.Errorf("detail troppo lungo")
	}
	switch r.Scope {
	case ambitoAsset, ambitoPorta, ambitoCVE, ambitoSegreto:
	default:
		return fmt.Errorf("scope %q non valido (asset, port, cve, secret)", r.Scope)
	}
	if len(r.All)+len(r.Any) == 0 {
		return fmt.Errorf("serve almeno una condizione in all o in any")
	}
	if len(r.All) > maxCondizioni || len(r.Any) > maxCondizioni || len(r.None) > maxCondizioni {
		return fmt.Errorf("al massimo %d condizioni per lista", maxCondizioni)
	}
	for _, lista := range [][]Condizione{r.All, r.Any, r.None} {
		for i := range lista {
			if err := lista[i].prepara(); err != nil {
				return err
			}
		}
	}
	if r.MinKinds < 0 || r.MinAssets < 0 || r.MinMembers < 0 || r.MinAssets > 10000 {
		return fmt.Errorf("min_kinds, min_assets e min_members non possono essere negativi")
	}
	if r.Raise < 0 || r.Raise > 4 {
		return fmt.Errorf("raise fra 0 e 4")
	}
	if r.Severity != "" {
		g, ok := findingkit.Gravita(r.Severity)
		if !ok {
			return fmt.Errorf("severity %q non valida", r.Severity)
		}
		r.gravita = g
	}
	if len(r.References) > 10 {
		return fmt.Errorf("al massimo 10 references")
	}
	for _, u := range r.References {
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			return fmt.Errorf("reference %q: solo URL http(s)", u)
		}
	}
	return nil
}

func (c *Condizione) prepara() error {
	for _, l := range []Lista{c.Kind, c.Key, c.Asset, c.Severity} {
		if len(l) > maxPattern {
			return fmt.Errorf("al massimo %d pattern per campo", maxPattern)
		}
		for _, p := range l {
			if len(p) > maxLungPattern {
				return fmt.Errorf("pattern troppo lungo")
			}
		}
	}
	for _, s := range c.Severity {
		if _, ok := findingkit.Gravita(s); !ok {
			return fmt.Errorf("severity %q non valida", s)
		}
	}
	for _, s := range []string{c.MinSeverity, c.MaxSeverity} {
		if s != "" {
			if _, ok := findingkit.Gravita(s); !ok {
				return fmt.Errorf("gravità %q non valida", s)
			}
		}
	}
	if len(c.Port) > maxPorte {
		return fmt.Errorf("al massimo %d porte", maxPorte)
	}
	for _, p := range c.Port {
		if p < 1 || p > 65535 {
			return fmt.Errorf("porta %d fuori da 1-65535", p)
		}
	}
	if len(c.Evidence) > maxCampiEvidenza {
		return fmt.Errorf("al massimo %d campi di evidence per condizione", maxCampiEvidenza)
	}
	c.evidenza = nil
	for percorso, raw := range c.Evidence {
		if percorso == "" || len(percorso) > maxLungPattern {
			return fmt.Errorf("percorso di evidence non valido")
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("evidence.%s: %w", percorso, err)
		}
		ops, isMap := v.(map[string]any)
		if !isMap {
			// Un valore semplice è un'uguaglianza (true vale come "vero").
			c.evidenza = append(c.evidenza, confronto{percorso: percorso, op: "eq", valore: v})
			continue
		}
		if len(ops) == 0 {
			return fmt.Errorf("evidence.%s: oggetto vuoto", percorso)
		}
		for op, val := range ops {
			if !operatori[op] {
				return fmt.Errorf("evidence.%s: operatore %q sconosciuto (exists, truthy, eq, ne, gt, gte, lt, lte, glob, in)", percorso, op)
			}
			switch op {
			case "gt", "gte", "lt", "lte":
				if _, ok := findingkit.Numero(val); !ok {
					return fmt.Errorf("evidence.%s.%s: serve un numero", percorso, op)
				}
			case "glob":
				if _, ok := val.(string); !ok {
					return fmt.Errorf("evidence.%s.glob: serve un testo", percorso)
				}
			case "in":
				l, ok := val.([]any)
				if !ok || len(l) > maxPattern {
					return fmt.Errorf("evidence.%s.in: serve una lista di al massimo %d valori", percorso, maxPattern)
				}
			case "exists", "truthy":
				if _, ok := val.(bool); !ok {
					return fmt.Errorf("evidence.%s.%s: serve true o false", percorso, op)
				}
			}
			c.evidenza = append(c.evidenza, confronto{percorso: percorso, op: op, valore: val})
		}
	}
	// Ordine stabile: la mappa non ne ha uno.
	ordinaConfronti(c.evidenza)
	return nil
}

func ordinaConfronti(cs []confronto) {
	for i := 1; i < len(cs); i++ {
		for j := i; j > 0 && (cs[j].percorso < cs[j-1].percorso || (cs[j].percorso == cs[j-1].percorso && cs[j].op < cs[j-1].op)); j-- {
			cs[j], cs[j-1] = cs[j-1], cs[j]
		}
	}
}
