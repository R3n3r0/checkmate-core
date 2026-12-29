package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// violazione dice perche' una rete e' fuori dalla regola ("" = dentro).
func violazione(o opzioni, r Rete) string {
	var motivi []string
	if o.paesi != nil && r.Paese != "" && !o.paesi[r.Paese] {
		motivi = append(motivi, "paese "+r.Paese+" non ammesso")
	}
	if o.asn != nil {
		ok := false
		for _, a := range r.ASN {
			if o.asn[a] {
				ok = true
			}
		}
		if !ok {
			if len(r.ASN) == 0 {
				motivi = append(motivi, "nessun ASN annuncia l'indirizzo")
			} else {
				motivi = append(motivi, "ASN "+asnTesto(r.ASN)+" non ammesso")
			}
		}
	}
	return strings.Join(motivi, ", ")
}

func asnTesto(l []int64) string {
	var s []string
	for _, a := range l {
		s = append(s, "AS"+strconv.FormatInt(a, 10))
	}
	return strings.Join(s, " ")
}

func finding(a enrich.Asset, fuori []map[string]any, o opzioni) plugincontract.Finding {
	var motivi []string
	for _, x := range fuori {
		motivi = append(motivi, fmt.Sprintf("%s (%s)", x["ip"], x["reason"]))
	}
	ammessi := map[string]any{}
	if o.paesi != nil {
		var p []string
		for k := range o.paesi {
			p = append(p, k)
		}
		sort.Strings(p)
		ammessi["countries"] = p
	}
	if o.asn != nil {
		var l []int64
		for k := range o.asn {
			l = append(l, k)
		}
		sort.Slice(l, func(i, j int) bool { return l[i] < l[j] })
		ammessi["asns"] = l
	}
	f := plugincontract.Finding{
		Asset: a.Nome, Kind: kind, Key: chiaveFinding, Severity: o.sev,
		Title: fmt.Sprintf("%s fuori dai paesi o dagli ASN attesi", a.Nome),
		Detail: "L'asset e' annunciato o registrato fuori da quanto ammesso: " + strings.Join(motivi, "; ") +
			". Verificare che sia davvero un asset dell'organizzazione e dove e' ospitato; se e' atteso, aggiornare allowed_countries o allowed_asns.",
		Evidence:   map[string]any{"networks": fuori, "allowed": ammessi},
		References: []string{riferimento},
	}
	f.Normalize()
	return f
}
