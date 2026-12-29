package main

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
)

// --- Ubuntu ---------------------------------------------------------------

type recordOSV struct {
	ID       string `json:"id"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// regexEcoUbuntu legge "Ubuntu:22.04:LTS", "Ubuntu:24.10", "Ubuntu:Pro:18.04:LTS".
var regexEcoUbuntu = regexp.MustCompile(`^Ubuntu:(Pro:)?(\d{2}\.\d{2})(?::LTS)?$`)

// Ubuntu legge i record OSV di Canonical (UBUNTU-CVE-…) per CVE. Un 404 vuol
// dire che Ubuntu non ha un record per la CVE.
func (c *Client) Ubuntu(ctx context.Context, base, cve string) (DatiCVE, error) {
	b, err := c.get(ctx, base+"/UBUNTU-"+cve, maxRecordUbuntu)
	if err != nil {
		return DatiCVE{}, err
	}
	if b == nil {
		return DatiCVE{Letto: adesso().Unix()}, nil
	}
	return LeggiOSVUbuntu(b)
}

// LeggiOSVUbuntu riduce un record OSV di Ubuntu. Una release con un evento
// "fixed" e' corretta da quella versione; senza, il pacchetto e' vulnerabile
// e non ancora corretto. Le release che il record non elenca non sono
// affette oppure non hanno il pacchetto: il record non lo distingue, e il
// plugin non ne deduce nulla.
func LeggiOSVUbuntu(b []byte) (DatiCVE, error) {
	var r recordOSV
	if err := json.Unmarshal(b, &r); err != nil {
		return DatiCVE{}, fmt.Errorf("record OSV non leggibile")
	}
	d := DatiCVE{Trovata: true, Letto: adesso().Unix(), Pacchetti: map[string]map[string]StatoPacchetto{}}
	for _, a := range r.Affected {
		m := regexEcoUbuntu.FindStringSubmatch(a.Package.Ecosystem)
		nome := a.Package.Name
		if m == nil || nome == "" || len(nome) > maxCampoFonte {
			continue
		}
		rel := m[2]
		if m[1] != "" {
			rel = "pro:" + rel
		}
		if d.Pacchetti[nome] == nil {
			if len(d.Pacchetti) >= maxPacchettiCVE {
				continue
			}
			d.Pacchetti[nome] = map[string]StatoPacchetto{}
		}
		s := d.Pacchetti[nome][rel]
		for _, rg := range a.Ranges {
			if rg.Type != "ECOSYSTEM" {
				continue
			}
			for _, e := range rg.Events {
				if f := e["fixed"]; f != "" && len(f) <= maxCampoFonte && len(s.Fix) < maxFixPerStato && !contiene(s.Fix, f) {
					s.Fix = append(s.Fix, f)
				}
			}
		}
		if len(s.Fix) > 0 {
			s.Stato = statoCorretto
		} else {
			s.Stato = statoAperto
		}
		d.Pacchetti[nome][rel] = s
	}
	return d, nil
}
