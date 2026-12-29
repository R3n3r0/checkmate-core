package lockfilekit

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"regexp"
	"strings"
)

// --- Maven -----------------------------------------------------------------------

type dipPom struct {
	Gruppo    string `xml:"groupId"`
	Artefatto string `xml:"artifactId"`
	Versione  string `xml:"version"`
	Scope     string `xml:"scope"`
}

type proprietaPom map[string]string

func (p *proprietaPom) UnmarshalXML(d *xml.Decoder, inizio xml.StartElement) error {
	*p = proprietaPom{}
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			var v string
			if err := d.DecodeElement(&v, &t); err != nil {
				return err
			}
			if len(*p) < 2000 {
				(*p)[t.Name.Local] = strings.TrimSpace(v)
			}
		case xml.EndElement:
			return nil
		}
	}
}

var proprietaRif = regexp.MustCompile(`\$\{([^}]+)\}`)

func leggiPom(b []byte) ([]Dipendenza, error) {
	var pom struct {
		Gruppo   string       `xml:"groupId"`
		Versione string       `xml:"version"`
		Prop     proprietaPom `xml:"properties"`
		Parent   struct {
			Gruppo   string `xml:"groupId"`
			Versione string `xml:"version"`
		} `xml:"parent"`
		Gestite []dipPom `xml:"dependencyManagement>dependencies>dependency"`
		Dip     []dipPom `xml:"dependencies>dependency"`
	}
	dec := xml.NewDecoder(bytes.NewReader(b))
	// Niente entita' esterne: encoding/xml non le espande, e Strict rifiuta
	// le entita' sconosciute.
	dec.Strict = true
	if err := dec.Decode(&pom); err != nil {
		return nil, fmt.Errorf("pom.xml non interpretabile: %v", err)
	}
	prop := map[string]string{}
	for k, v := range pom.Prop {
		prop[k] = v
	}
	prop["project.version"], prop["version"] = primoNonVuoto(pom.Versione, pom.Parent.Versione), primoNonVuoto(pom.Versione, pom.Parent.Versione)
	prop["project.groupId"] = primoNonVuoto(pom.Gruppo, pom.Parent.Gruppo)
	prop["project.parent.version"] = pom.Parent.Versione
	risolvi := func(s string) string {
		// Due giri bastano per le proprieta' definite in funzione di altre.
		for i := 0; i < 3 && strings.Contains(s, "${"); i++ {
			s = proprietaRif.ReplaceAllStringFunc(s, func(m string) string {
				if v, ok := prop[m[2:len(m)-1]]; ok && v != "" {
					return v
				}
				return m
			})
		}
		return strings.TrimSpace(s)
	}
	gestite := map[string]string{}
	for _, g := range pom.Gestite {
		gestite[risolvi(g.Gruppo)+":"+risolvi(g.Artefatto)] = g.Versione
	}
	var out []Dipendenza
	for _, d := range pom.Dip {
		nome := risolvi(d.Gruppo) + ":" + risolvi(d.Artefatto)
		ver := d.Versione
		if strings.TrimSpace(ver) == "" {
			ver = gestite[nome]
		}
		dip := Dipendenza{Nome: nome, Versione: risolvi(ver), Dev: d.Scope == "test"}
		switch {
		case strings.TrimSpace(ver) == "":
			dip.NonRisolta = "versione dal parent o da un BOM, non nel file"
		case strings.Contains(dip.Versione, "${"):
			dip.NonRisolta = "proprieta' " + dip.Versione + " non definita nel file"
		case strings.ContainsAny(dip.Versione, "[]()"):
			dip.NonRisolta = "intervallo di versioni"
		}
		if strings.Contains(nome, "${") {
			dip.NonRisolta = "groupId o artifactId da una proprieta' non definita"
		}
		out = append(out, dip)
	}
	return out, nil
}

func primoNonVuoto(s ...string) string {
	for _, x := range s {
		if x = strings.TrimSpace(x); x != "" {
			return x
		}
	}
	return ""
}
