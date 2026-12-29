package detectengine

import (
	"fmt"
	"regexp"
	"sort"

	"go-va-continous-scanner/plugincontract"
)

// Motore e' un ruleset compilato, pronto a valutare risposte.
type Motore struct {
	regole []regolaCompilata
}

var idRegola = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Compila trasforma le regole in un motore, validandole. Un errore descrive
// quale regola e perche': il ruleset e' dati, e un dato sbagliato va spiegato.
func Compila(regole []Regola) (*Motore, error) {
	m := &Motore{}
	visti := map[string]bool{}
	for _, r := range regole {
		if !idRegola.MatchString(r.ID) {
			return nil, fmt.Errorf("regola %q: ID non valido (minuscolo, kebab-case)", r.ID)
		}
		if visti[r.ID] {
			return nil, fmt.Errorf("regola %q: ID duplicato", r.ID)
		}
		visti[r.ID] = true
		if r.Kind == "" || r.Titolo == "" {
			return nil, fmt.Errorf("regola %q: kind e titolo sono obbligatori", r.ID)
		}
		if !r.Gravita.Valid() {
			return nil, fmt.Errorf("regola %q: gravita %q non valida", r.ID, r.Gravita)
		}
		if len(r.Match) == 0 {
			return nil, fmt.Errorf("regola %q: serve almeno un match", r.ID)
		}
		rc := regolaCompilata{Regola: r}
		for i, mt := range r.Match {
			if mt.Dove != "corpo" && mt.Dove != "header" {
				return nil, fmt.Errorf("regola %q, match %d: dove %q (atteso corpo|header)", r.ID, i, mt.Dove)
			}
			if mt.Dove == "header" && mt.Header == "" {
				return nil, fmt.Errorf("regola %q, match %d: header senza nome", r.ID, i)
			}
			if mt.Regex == "" && len(mt.Parole) == 0 {
				return nil, fmt.Errorf("regola %q, match %d: serve regex o parole", r.ID, i)
			}
			if mt.Versione && mt.Regex == "" {
				return nil, fmt.Errorf("regola %q, match %d: versione richiede una regex", r.ID, i)
			}
			mc := matchCompilato{Match: mt}
			if mt.Regex != "" {
				re, err := regexp.Compile(mt.Regex)
				if err != nil {
					return nil, fmt.Errorf("regola %q, match %d: regex non valida: %v", r.ID, i, err)
				}
				mc.re = re
			}
			rc.match = append(rc.match, mc)
		}
		m.regole = append(m.regole, rc)
	}
	return m, nil
}

// IDRegole ritorna gli ID delle regole, ordinati.
func (m *Motore) IDRegole() []string {
	out := make([]string, 0, len(m.regole))
	for _, r := range m.regole {
		out = append(out, r.ID)
	}
	sort.Strings(out)
	return out
}

// Dettagli ritorna la regola per ID (senza le espressioni compilate), per
// costruire un finding da un esito. false se l'ID non esiste.
func (m *Motore) Dettagli(id string) (Regola, bool) {
	for _, r := range m.regole {
		if r.ID == id {
			return r.Regola, true
		}
	}
	return Regola{}, false
}

// GravitaDi ritorna la gravita di una regola per ID (vuota se assente).
func (m *Motore) GravitaDi(id string) plugincontract.Severity {
	if r, ok := m.Dettagli(id); ok {
		return r.Gravita
	}
	return ""
}
