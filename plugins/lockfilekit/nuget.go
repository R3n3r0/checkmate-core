package lockfilekit

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"sort"
	"strings"
)

// --- NuGet -----------------------------------------------------------------------

func leggiNuGet(b []byte) ([]Dipendenza, error) {
	var lock struct {
		Dip map[string]map[string]struct {
			Tipo    string `json:"type"`
			Risolta string `json:"resolved"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("packages.lock.json non interpretabile: %v", err)
	}
	quadri := make([]string, 0, len(lock.Dip))
	for k := range lock.Dip {
		quadri = append(quadri, k)
	}
	sort.Strings(quadri)
	var out []Dipendenza
	for _, q := range quadri {
		for nome, v := range lock.Dip[q] {
			if strings.EqualFold(v.Tipo, "Project") {
				continue
			}
			d := Dipendenza{Nome: nome, Versione: v.Risolta}
			if v.Risolta == "" {
				d.NonRisolta = "senza versione risolta"
			}
			out = append(out, d)
		}
	}
	return out, nil
}

func leggiPackagesConfig(b []byte) ([]Dipendenza, error) {
	var cfg struct {
		Pacchetti []struct {
			ID       string `xml:"id,attr"`
			Versione string `xml:"version,attr"`
			Dev      string `xml:"developmentDependency,attr"`
		} `xml:"package"`
	}
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = true
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("packages.config non interpretabile: %v", err)
	}
	var out []Dipendenza
	for _, p := range cfg.Pacchetti {
		out = append(out, Dipendenza{Nome: p.ID, Versione: p.Versione, Dev: strings.EqualFold(p.Dev, "true")})
	}
	return out, nil
}
