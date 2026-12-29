package main

import (
	"regexp"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// Esiti di una valutazione.
const (
	// esitoNonAffetto: la distribuzione dice che il pacchetto della release
	// non e' mai stato vulnerabile.
	esitoNonAffetto = "not-affected"
	// esitoCorretto: la versione installata e' almeno quella corretta dalla
	// distribuzione (il backport che lo scanner, guardando la versione
	// upstream, non vede).
	esitoCorretto = "fixed"
	// esitoAffetto: la distribuzione conferma la vulnerabilita'.
	esitoAffetto = "affected"
	// esitoIgnoto: mancano dati per dire qualcosa. Non e' "probabilmente
	// vero" ne' "probabilmente falso".
	esitoIgnoto = "unknown"
)

// EsitoCVE e' la valutazione di una CVE del finding.
type EsitoCVE struct {
	CVE       string `json:"cve"`
	Esito     string `json:"verdict"`
	Pacchetto string `json:"package,omitempty"`
	Release   string `json:"release,omitempty"`
	Fix       string `json:"fixed_version,omitempty"`
	Nota      string `json:"source_note,omitempty"`
	Motivo    string `json:"reason"`
	// epocaEreditata: la versione installata non aveva l'epoca e si e'
	// presa quella della versione corretta.
	epocaEreditata bool
}

// Valutazione e' l'esito di un finding.
type Valutazione struct {
	Finding  plugincontract.Finding
	CVE      []string
	Contesto Contesto
	Fonte    string
	Esito    string
	// Probabilita di falso positivo, 0-1; negativa se non valutabile.
	Probabilita float64
	Confidenza  string
	PerCVE      []EsitoCVE
	Motivo      string
}

// regexCVEInterna trova la CVE negli id di OSV delle distribuzioni
// (DEBIAN-CVE-…, UBUNTU-CVE-…), che enrich.CVEsDi non legge.
var regexCVEInterna = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]{4,7}$`)

// cveDi ritorna le CVE di un finding.
func cveDi(f plugincontract.Finding) []string {
	if l := enrich.CVEsDi(f); len(l) > 0 {
		return l
	}
	if f.Kind == "package-vuln" {
		if i := strings.LastIndexByte(f.Key, '/'); i >= 0 {
			if m := regexCVEInterna.FindString(f.Key[i+1:]); m != "" {
				return []string{m}
			}
		}
	}
	return nil
}

// etichetteFonte sono i nomi delle fonti per le persone.
var etichetteFonte = map[string]string{
	fonteDebian: "Debian security tracker", fonteUbuntu: "Ubuntu (OSV)", fonteRedHat: "Red Hat VEX",
}

// riferimento e' la pagina pubblica della CVE presso la fonte.
func riferimento(fonte, cve string) string {
	switch fonte {
	case fonteDebian:
		return "https://security-tracker.debian.org/tracker/" + cve
	case fonteUbuntu:
		return "https://ubuntu.com/security/" + cve
	case fonteRedHat:
		return "https://access.redhat.com/security/cve/" + cve
	}
	return ""
}
