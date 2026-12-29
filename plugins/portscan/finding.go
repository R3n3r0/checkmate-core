package main

import (
	"fmt"

	"go-va-continous-scanner/plugincontract"
)

// FindingPorte produce un finding open-port per ogni porta aperta. port-scan
// non riconosce i servizi: titolo ed evidenza dicono solo che la porta
// risponde. La chiave "tcp/<porta>" e' la stessa di nmap-scan, cosi' i due
// scanner sono intercambiabili anche per lo storico dei finding.
func FindingPorte(host string, aperte []int) []plugincontract.Finding {
	out := make([]plugincontract.Finding, 0, len(aperte))
	for _, p := range aperte {
		out = append(out, plugincontract.Finding{
			Asset:    host,
			Kind:     "open-port",
			Key:      fmt.Sprintf("tcp/%d", p),
			Severity: plugincontract.SeverityInfo,
			Title:    fmt.Sprintf("Porta tcp/%d aperta", p),
			Port:     p,
			Protocol: "tcp",
			Evidence: map[string]any{"scanner": "tcp-connect"},
		})
	}
	return out
}
