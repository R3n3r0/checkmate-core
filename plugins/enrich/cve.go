package enrich

import (
	"go-va-continous-scanner/plugincontract"
	"regexp"
	"strings"
)

// CVE

// RegexCVE e' la forma canonica di un identificativo CVE.
var RegexCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)

// MaxCVEPerFinding e' il tetto alle CVE lette da evidence.cves di un finding.
const MaxCVEPerFinding = 50

// CVEDi ritorna la CVE di un finding: la prima di CVEsDi.
func CVEDi(f plugincontract.Finding) (string, bool) {
	if l := CVEsDi(f); len(l) > 0 {
		return l[0], true
	}
	return "", false
}

// CVEsDi ritorna le CVE di un finding, solo in forma canonica e senza
// doppioni:
//   - "cve" (cve-lookup, shodan-host): la key;
//   - "package-vuln" (osv-lookup, container-scan, <ecosistema>/<pacchetto>/<id>):
//     l'ultimo segmento della key;
//   - "scanner-vuln" (scanner-import, <fonte>/<plugin_id>), "vendor-advisory"
//     (csaf-advisory, <publisher>/<tracking_id>) e "ssvc"
//     (vuln-priority-intel, key <CVE-ID>): la key se e' una CVE, poi la lista
//     evidence.cves nell'ordine in cui arriva, al massimo MaxCVEPerFinding.
//
// Gli altri kind non hanno CVE: kev-check, epss-score ed exploit-intel li
// passano invariati.
func CVEsDi(f plugincontract.Finding) []string {
	switch f.Kind {
	case "cve":
		if RegexCVE.MatchString(f.Key) {
			return []string{f.Key}
		}
	case "package-vuln":
		if i := strings.LastIndexByte(f.Key, '/'); i >= 0 && RegexCVE.MatchString(f.Key[i+1:]) {
			return []string{f.Key[i+1:]}
		}
	case "scanner-vuln", "vendor-advisory", "ssvc":
		var out []string
		visti := map[string]bool{}
		aggiungi := func(s string) {
			if len(out) < MaxCVEPerFinding && RegexCVE.MatchString(s) && !visti[s] {
				visti[s] = true
				out = append(out, s)
			}
		}
		aggiungi(f.Key)
		switch l := f.Evidence["cves"].(type) {
		case []any:
			for _, v := range l {
				if s, ok := v.(string); ok {
					aggiungi(s)
				}
			}
		case []string:
			for _, s := range l {
				aggiungi(s)
			}
		}
		return out
	}
	return nil
}
