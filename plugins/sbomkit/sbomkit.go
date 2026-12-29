// Package sbomkit e' la libreria comune dei plugin che leggono una SBOM
// (sbom-import, sbom-generate). Non e' un plugin.
//
// Legge CycloneDX JSON 1.2-1.6 e SPDX JSON 2.2/2.3, ne ricava i componenti
// con nome, versione, purl e licenze, e traduce i purl negli ecosistemi di
// OSV (npm, PyPI, Maven, Go, Debian:12, Alpine:v3.19, Ubuntu:22.04:LTS...),
// nella forma dell'uscita packages che osv-lookup interroga. Non apre
// connessioni e non legge file: tutto cio' che interpreta arriva da chi la
// chiama.
package sbomkit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Tetti condivisi.
const (
	// ComponentiMassimo e' il tetto ai componenti di una SBOM: coincide con
	// max_packages di osv-lookup.
	ComponentiMassimo = 10000
	// MaxProfondita limita l'annidamento dei componenti CycloneDX.
	MaxProfondita = 32
	MaxNome       = 256
	MaxVersione   = 128
	// maxLicenze e' il numero di licenze tenute per componente.
	maxLicenze = 10
	maxLicenza = 200
)

// Componente e' un componente della SBOM prima della traduzione in pacchetto
// OSV.
type Componente struct {
	Nome     string
	Versione string
	Purl     string
	// Licenze sono gli identificativi o le espressioni SPDX dichiarati per
	// il componente (CycloneDX licenses, SPDX licenseConcluded e
	// licenseDeclared), senza NOASSERTION e NONE.
	Licenze []string
}

// SBOM e' cio' che serve di una SBOM, qualunque sia il formato.
type SBOM struct {
	Formato    string
	Versione   string
	Nome       string // il componente descritto, candidato asset
	Componenti []Componente
}

// Interpreta riconosce il formato ("", "auto", "cyclonedx", "spdx") e legge
// i componenti, entro max.
func Interpreta(b []byte, formato string, max int) (*SBOM, error) {
	b = bytes.TrimSpace(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")))
	if len(b) == 0 {
		return nil, fmt.Errorf("SBOM vuota")
	}
	if b[0] != '{' {
		if b[0] == '<' {
			return nil, fmt.Errorf("SBOM in XML non supportata: serve la forma JSON di CycloneDX o SPDX")
		}
		return nil, fmt.Errorf("SBOM non in JSON (il formato tag-value di SPDX non e' supportato)")
	}
	var testa struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		SPDXVersion string `json:"spdxVersion"`
	}
	if err := json.Unmarshal(b, &testa); err != nil {
		return nil, fmt.Errorf("SBOM non interpretabile: %v", err)
	}
	if formato == "" || formato == "auto" {
		switch {
		case strings.EqualFold(testa.BomFormat, "CycloneDX"):
			formato = "cyclonedx"
		case testa.SPDXVersion != "":
			formato = "spdx"
		default:
			return nil, fmt.Errorf("formato della SBOM non riconosciuto: manca bomFormat (CycloneDX) o spdxVersion (SPDX)")
		}
	}
	if formato == "cyclonedx" {
		return leggiCDX(b, max)
	}
	return leggiSPDX(b, max)
}

// Tronca accorcia s a n caratteri, con i puntini.
func Tronca(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
