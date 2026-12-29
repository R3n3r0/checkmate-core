package main

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

func finding(l *lavoro) plugincontract.Finding {
	ev := map[string]any{"list": l.zona, "codes": l.esito.Codici, "meaning": l.esito.Signif}
	if l.ip != "" {
		ev["ips"] = []string{l.ip}
	}
	oggetto := "L'indirizzo"
	if l.asset.Dominio() && l.ip == "" {
		oggetto = "Il dominio"
	} else if l.asset.Dominio() {
		oggetto = "Un indirizzo del nome"
	}
	rif := []string{}
	if spamhaus(l.zona) {
		rif = append(rif, riferimentoSpamhau)
	}
	f := plugincontract.Finding{
		Asset: l.asset.Nome, Kind: kind, Key: "dnsbl/" + l.zona, Severity: l.esito.Gravita,
		Title: fmt.Sprintf("%s elencato nella DNSBL %s", l.asset.Nome, l.zona),
		Detail: fmt.Sprintf("%s compare in %s: %s. Verificare la causa (host compromesso, spam, range dinamico) e chiedere la rimozione alla lista una volta risolta.",
			oggetto, l.zona, strings.Join(l.esito.Signif, "; ")),
		Evidence: ev, References: rif,
	}
	f.Normalize()
	return f
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
