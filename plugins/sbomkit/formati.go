package sbomkit

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
)

// --- formati ---

type licenzaCDX struct {
	License *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"license"`
	Expression string `json:"expression"`
}

type componenteCDX struct {
	Type       string          `json:"type"`
	Group      string          `json:"group"`
	Name       string          `json:"name"`
	Version    string          `json:"version"`
	Purl       string          `json:"purl"`
	Licenses   []licenzaCDX    `json:"licenses"`
	Components []componenteCDX `json:"components"`
}

type bomCDX struct {
	BomFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Metadata    struct {
		Component *componenteCDX `json:"component"`
	} `json:"metadata"`
	Components []componenteCDX `json:"components"`
}

type pacchettoSPDX struct {
	SPDXID           string `json:"SPDXID"`
	Name             string `json:"name"`
	VersionInfo      string `json:"versionInfo"`
	LicenseConcluded string `json:"licenseConcluded"`
	LicenseDeclared  string `json:"licenseDeclared"`
	ExternalRefs     []struct {
		Category string `json:"referenceCategory"`
		Type     string `json:"referenceType"`
		Locator  string `json:"referenceLocator"`
	} `json:"externalRefs"`
}

type docSPDX struct {
	SPDXVersion       string          `json:"spdxVersion"`
	Name              string          `json:"name"`
	DocumentDescribes []string        `json:"documentDescribes"`
	Packages          []pacchettoSPDX `json:"packages"`
	Relationships     []struct {
		Element string `json:"spdxElementId"`
		Type    string `json:"relationshipType"`
		Related string `json:"relatedSpdxElement"`
	} `json:"relationships"`
}

var (
	versioniCDX  = map[string]bool{"1.2": true, "1.3": true, "1.4": true, "1.5": true, "1.6": true}
	versioniSPDX = map[string]bool{"SPDX-2.2": true, "SPDX-2.3": true}
)

func leggiCDX(b []byte, max int) (*SBOM, error) {
	var bom bomCDX
	if err := json.Unmarshal(b, &bom); err != nil {
		return nil, fmt.Errorf("SBOM CycloneDX non interpretabile: %v", err)
	}
	if !strings.EqualFold(bom.BomFormat, "CycloneDX") {
		return nil, fmt.Errorf("non e' una SBOM CycloneDX (bomFormat %q)", Tronca(bom.BomFormat, 40))
	}
	if !versioniCDX[bom.SpecVersion] {
		return nil, fmt.Errorf("specVersion CycloneDX %q non supportata (1.2-1.6)", Tronca(bom.SpecVersion, 20))
	}
	s := &SBOM{Formato: "cyclonedx", Versione: bom.SpecVersion}
	if c := bom.Metadata.Component; c != nil {
		s.Nome = strings.TrimSpace(c.Name)
	}
	var visita func(cc []componenteCDX, prof int) error
	visita = func(cc []componenteCDX, prof int) error {
		if prof > MaxProfondita {
			return fmt.Errorf("componenti annidati oltre %d livelli", MaxProfondita)
		}
		for _, c := range cc {
			if len(s.Componenti) >= max {
				return fmt.Errorf("la SBOM ha piu' di %d componenti: alza max_components (al massimo %d)", max, ComponentiMassimo)
			}
			nome := strings.TrimSpace(c.Name)
			if g := strings.TrimSpace(c.Group); g != "" && nome != "" {
				nome = g + "/" + nome
			}
			var lic []string
			for _, l := range c.Licenses {
				switch {
				case strings.TrimSpace(l.Expression) != "":
					lic = aggiungiLicenza(lic, l.Expression)
				case l.License != nil && strings.TrimSpace(l.License.ID) != "":
					lic = aggiungiLicenza(lic, l.License.ID)
				case l.License != nil:
					lic = aggiungiLicenza(lic, l.License.Name)
				}
			}
			s.Componenti = append(s.Componenti, Componente{Nome: nome, Versione: strings.TrimSpace(c.Version), Purl: strings.TrimSpace(c.Purl), Licenze: lic})
			if err := visita(c.Components, prof+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := visita(bom.Components, 1); err != nil {
		return nil, err
	}
	return s, nil
}

func leggiSPDX(b []byte, max int) (*SBOM, error) {
	var doc docSPDX
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("documento SPDX non interpretabile: %v", err)
	}
	if !versioniSPDX[doc.SPDXVersion] {
		return nil, fmt.Errorf("spdxVersion %q non supportata (SPDX-2.2, SPDX-2.3)", Tronca(doc.SPDXVersion, 20))
	}
	if len(doc.Packages) > max {
		return nil, fmt.Errorf("il documento SPDX ha %d pacchetti, oltre %d: alza max_components (al massimo %d)", len(doc.Packages), max, ComponentiMassimo)
	}
	s := &SBOM{Formato: "spdx", Versione: strings.TrimPrefix(doc.SPDXVersion, "SPDX-")}

	// Il pacchetto descritto dal documento e' l'applicazione o l'immagine
	// stessa: da' il nome all'asset e non e' una dipendenza da interrogare.
	radici := map[string]bool{}
	for _, id := range doc.DocumentDescribes {
		radici[id] = true
	}
	for _, r := range doc.Relationships {
		if r.Element == "SPDXRef-DOCUMENT" && strings.EqualFold(r.Type, "DESCRIBES") {
			radici[r.Related] = true
		}
	}
	for _, p := range doc.Packages {
		if radici[p.SPDXID] {
			if s.Nome == "" {
				s.Nome = strings.TrimSpace(p.Name)
			}
			continue
		}
		g := Componente{Nome: strings.TrimSpace(p.Name), Versione: strings.TrimSpace(p.VersionInfo)}
		for _, r := range p.ExternalRefs {
			cat := strings.ReplaceAll(strings.ToUpper(r.Category), "_", "-")
			if cat == "PACKAGE-MANAGER" && strings.EqualFold(r.Type, "purl") {
				g.Purl = strings.TrimSpace(r.Locator)
				break
			}
		}
		// La licenza concessa (concluded) e' quella che vale; quella
		// dichiarata dall'autore e' il ripiego.
		g.Licenze = aggiungiLicenza(g.Licenze, p.LicenseConcluded)
		if len(g.Licenze) == 0 {
			g.Licenze = aggiungiLicenza(g.Licenze, p.LicenseDeclared)
		}
		s.Componenti = append(s.Componenti, g)
	}
	if s.Nome == "" {
		s.Nome = strings.TrimSpace(doc.Name)
	}
	return s, nil
}

// aggiungiLicenza tiene l'identificativo o l'espressione SPDX, senza i
// segnaposto NOASSERTION e NONE, senza doppioni e entro i tetti.
func aggiungiLicenza(l []string, v string) []string {
	v = strings.TrimSpace(v)
	switch strings.ToUpper(v) {
	case "", "NOASSERTION", "NONE":
		return l
	}
	if len(l) >= maxLicenze || strings.ContainsFunc(v, unicode.IsControl) {
		return l
	}
	v = Tronca(v, maxLicenza)
	for _, x := range l {
		if x == v {
			return l
		}
	}
	return append(l, v)
}
