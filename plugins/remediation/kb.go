package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// Voce è una voce della base di conoscenza.
type Voce struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	Key         []string `json:"key,omitempty"`
	EvidenceKEV bool     `json:"evidence_kev,omitempty"`
	Title       string   `json:"title"`
	Steps       []string `json:"steps"`
	Effort      string   `json:"effort"`
	References  []string `json:"references,omitempty"`
}

// Sforzi ammessi, dal più leggero.
var rankSforzo = map[string]int{"low": 0, "medium": 1, "high": 2}

var idValido = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

const (
	maxVociUtente = 100
	maxPassi      = 20
	maxFindingAz  = 100
)

func (v Voce) valida() error {
	if !idValido.MatchString(v.ID) {
		return fmt.Errorf("id %q non valido", v.ID)
	}
	if v.Kind == "" || strings.TrimSpace(v.Title) == "" || len(v.Steps) == 0 || len(v.Steps) > maxPassi {
		return fmt.Errorf("voce %q: servono kind, title e da 1 a %d steps", v.ID, maxPassi)
	}
	if _, ok := rankSforzo[v.Effort]; !ok {
		return fmt.Errorf("voce %q: effort deve essere low, medium o high", v.ID)
	}
	for _, r := range v.References {
		if !strings.HasPrefix(r, "https://") && !strings.HasPrefix(r, "http://") {
			return fmt.Errorf("voce %q: reference %q non è una URL http(s)", v.ID, r)
		}
	}
	return nil
}

func caricaKB() ([]Voce, error) {
	var kb []Voce
	if err := json.Unmarshal(kbJSON, &kb); err != nil {
		return nil, fmt.Errorf("kb.json non valido: %w", err)
	}
	visti := map[string]bool{}
	for _, v := range kb {
		if err := v.valida(); err != nil {
			return nil, fmt.Errorf("kb.json: %w", err)
		}
		if visti[v.ID] {
			return nil, fmt.Errorf("kb.json: id %q ripetuto", v.ID)
		}
		visti[v.ID] = true
	}
	return kb, nil
}

type config struct {
	MinSeverity string                  `json:"min_severity"`
	KB          findingkit.Elenco[Voce] `json:"kb"`
}

type parametri struct {
	minimo plugincontract.Severity
	kb     []Voce
}

func leggiConfig(raw json.RawMessage) (parametri, error) {
	var c config
	if err := findingkit.LeggiConfig(raw, &c); err != nil {
		return parametri{}, err
	}
	p := parametri{minimo: plugincontract.SeverityLow}
	if c.MinSeverity != "" {
		g, ok := findingkit.Gravita(c.MinSeverity)
		if !ok {
			return p, fmt.Errorf("min_severity %q non valida", c.MinSeverity)
		}
		p.minimo = g
	}
	if len(c.KB) > maxVociUtente {
		return p, fmt.Errorf("kb: al massimo %d voci", maxVociUtente)
	}
	inclusa, err := caricaKB()
	if err != nil {
		return p, err
	}
	// Le voci dell'utente vengono prima: a parità di specificità vince la
	// prima, e una voce con lo stesso id sostituisce quella inclusa.
	sost := map[string]bool{}
	for i, v := range c.KB {
		if err := v.valida(); err != nil {
			return p, fmt.Errorf("kb[%d]: %w", i, err)
		}
		if sost[v.ID] {
			return p, fmt.Errorf("kb: id %q ripetuto", v.ID)
		}
		sost[v.ID] = true
		p.kb = append(p.kb, v)
	}
	for _, v := range inclusa {
		if !sost[v.ID] {
			p.kb = append(p.kb, v)
		}
	}
	return p, nil
}
