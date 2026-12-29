package main

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

var reCVE = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)

// Issue è un gruppo di finding che una regola ha riconosciuto.
type Issue struct {
	Regola  *Regola
	Asset   string // host, la CVE per l'ambito cve, l'impronta per secret
	Porta   int
	Gruppo  string // etichetta del gruppo nella key
	Membri  []plugincontract.Finding
	Base    plugincontract.Severity
	Gravita plugincontract.Severity
}

// raggruppa divide i finding per ambito. Le chiavi sono ordinate.
func raggruppa(scope string, fs []plugincontract.Finding) ([]string, map[string][]plugincontract.Finding) {
	gruppi := map[string][]plugincontract.Finding{}
	for _, f := range fs {
		var k string
		switch scope {
		case ambitoAsset:
			k = findingkit.Host(f.Asset)
		case ambitoPorta:
			p := findingkit.Porta(f)
			if p == 0 {
				continue
			}
			k = findingkit.Host(f.Asset) + "/" + strconv.Itoa(p)
		case ambitoCVE:
			m := reCVE.FindString(f.Key)
			if m == "" {
				continue
			}
			k = strings.ToUpper(m)
		case ambitoSegreto:
			k = improntaSegreto(f)
		}
		if k == "" || k == "/" {
			continue
		}
		gruppi[k] = append(gruppi[k], f)
	}
	chiavi := make([]string, 0, len(gruppi))
	for k := range gruppi {
		chiavi = append(chiavi, k)
	}
	sort.Strings(chiavi)
	return chiavi, gruppi
}

// kindSegreti sono i kind con l'impronta secretmask in evidence.hash.
var kindSegreti = map[string]bool{"js-secret": true, "code-secret": true}

var reImpronta = regexp.MustCompile(`^[0-9a-f]{12}$`)

// improntaSegreto ritorna il gruppo "secret/<impronta>" di un finding di
// segreto, o "" se non ha un'impronta secretmask valida. Con iac-scan su un
// repository l'impronta e' calcolata sulla riga redatta da trivy
// (evidence.hash_basis "redacted-match") e non vale per la correlazione.
func improntaSegreto(f plugincontract.Finding) string {
	if !kindSegreti[f.Kind] || f.Evidence == nil || f.Evidence["hash_basis"] == "redacted-match" {
		return ""
	}
	h, _ := f.Evidence["hash"].(string)
	if !reImpronta.MatchString(h) {
		return ""
	}
	return "secret/" + h
}

func ordinate(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
