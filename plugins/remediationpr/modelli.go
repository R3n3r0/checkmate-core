package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/findingkit"
)

// modelliIaC sono le patch revisionate per i finding iac-misconfig
// (modelli.json). Ognuna cambia una sola riga, che deve avere esattamente la
// forma attesa e stare fra le righe che trivy indica per il finding: se la
// configurazione errata nasce da un attributo assente (il caso piu'
// frequente), il modello non si applica e la correzione resta manuale. Un
// modello nuovo si aggiunge solo dopo una revisione: e' codice che scrive in
// un repository altrui.
//
//go:embed modelli.json
var modelliIaC []byte

// Modello e' una patch di una riga.
type Modello struct {
	ID          string   `json:"id"`
	Checks      []string `json:"checks"`
	File        []string `json:"files"`
	Match       string   `json:"match"`
	Replace     string   `json:"replace"`
	Title       string   `json:"title"`
	Description string   `json:"description"`

	re *regexp.Regexp
}

var reCheck = regexp.MustCompile(`^([A-Z]+)-?0*(\d+)$`)

// CanonicoCheck riduce l'identificativo di un check di trivy a una forma
// sola: "AVD-KSV-0017", "KSV017" e "KSV-17" diventano "KSV-17", "AWS-0086"
// diventa "AWS-86".
func CanonicoCheck(id string) string {
	id = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(id)), "AVD-")
	m := reCheck.FindStringSubmatch(id)
	if m == nil {
		return ""
	}
	n, err := strconv.Atoi(m[2])
	if err != nil {
		return ""
	}
	return m[1] + "-" + strconv.Itoa(n)
}

// CaricaModelli legge e compila i modelli inclusi.
func CaricaModelli() (map[string]*Modello, error) {
	var ms []*Modello
	if err := json.Unmarshal(modelliIaC, &ms); err != nil {
		return nil, fmt.Errorf("modelli IaC non validi: %w", err)
	}
	out := map[string]*Modello{}
	for _, m := range ms {
		re, err := regexp.Compile(m.Match)
		if err != nil {
			return nil, fmt.Errorf("modello %s: %w", m.ID, err)
		}
		m.re = re
		for _, c := range m.Checks {
			k := CanonicoCheck(c)
			if k == "" {
				return nil, fmt.Errorf("modello %s: check %q non valido", m.ID, c)
			}
			if _, dup := out[k]; dup {
				return nil, fmt.Errorf("check %s in due modelli", k)
			}
			out[k] = m
		}
	}
	return out, nil
}

// Applica cerca fra le righe da inizio a fine (1-based, comprese) quelle
// che il modello riconosce e ne ritorna la modifica. Nessuna riga, nessuna
// modifica.
func (m *Modello) Applica(file string, contenuto []byte, inizio, fine int) []Modifica {
	if !findingkit.GlobUno(m.File, nomeBase(file)) {
		return nil
	}
	rr := righe(contenuto)
	if inizio < 1 {
		inizio = 1
	}
	if fine < inizio || fine > len(rr) {
		fine = len(rr)
	}
	var out []Modifica
	for i := inizio; i <= fine && i <= len(rr); i++ {
		r := strings.TrimSuffix(rr[i-1], "\r")
		if !m.re.MatchString(r) {
			continue
		}
		dopo := m.re.ReplaceAllString(r, m.Replace)
		if strings.HasSuffix(rr[i-1], "\r") {
			dopo += "\r"
		}
		out = append(out, Modifica{Riga: i, Prima: rr[i-1], Dopo: dopo})
	}
	return out
}
