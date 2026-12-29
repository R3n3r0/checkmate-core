package main

import (
	"fmt"

	"go-va-continous-scanner/plugincontract"
)

// FindingPorte traduce i servizi in finding open-port, uno per porta aperta.
// La chiave e' "<protocollo>/<porta>": resta la stessa quando cambia la
// versione del servizio, che finisce nel titolo e nell'evidenza. Cosi' un
// aggiornamento di OpenSSH risulta come finding modificato, non come una porta
// chiusa e una aperta.
func FindingPorte(asset string, servizi []map[string]any) []plugincontract.Finding {
	out := make([]plugincontract.Finding, 0, len(servizi))
	for _, s := range servizi {
		porta, _ := s["port"].(int)
		proto, _ := s["protocol"].(string)
		if proto == "" {
			proto = "tcp"
		}
		evidenza := map[string]any{}
		for _, campo := range []string{"service", "product", "version", "extra_info", "tunnel"} {
			if v, _ := s[campo].(string); v != "" {
				evidenza[campo] = v
			}
		}
		if cpe, _ := s["cpe"].([]string); len(cpe) > 0 {
			lista := make([]any, len(cpe))
			for i, c := range cpe {
				lista[i] = c
			}
			evidenza["cpe"] = lista
		}

		titolo := fmt.Sprintf("Porta %s/%d aperta", proto, porta)
		nome, _ := s["service"].(string)
		banner, _ := s["banner"].(string)
		switch {
		case nome != "" && banner != "":
			titolo += fmt.Sprintf(": %s (%s)", nome, banner)
		case banner != "":
			titolo += ": " + banner
		case nome != "":
			titolo += ": " + nome
		}
		out = append(out, plugincontract.Finding{
			Asset:    asset,
			Kind:     "open-port",
			Key:      fmt.Sprintf("%s/%d", proto, porta),
			Severity: plugincontract.SeverityInfo,
			Title:    titolo,
			Port:     porta,
			Protocol: proto,
			Evidence: evidenza,
		})
	}
	return out
}
