package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

func (e *esame) output() plugincontract.Output {
	res := map[string]any{"host": e.host, "sni": e.o.SNI}
	ind := make([]string, 0, len(e.indirizzi))
	for _, ip := range e.indirizzi {
		ind = append(ind, ip.String())
	}
	res["addresses"] = ind
	res["ports"] = e.porte
	if len(e.avvisi) > 0 {
		res["warnings"] = e.avvisi
	}
	jarm := []any{}
	for _, ep := range e.porte {
		for _, ei := range ep.Indirizzi {
			if ei.JARM != "" {
				jarm = append(jarm, map[string]any{"host": e.host, "address": ei.IP, "port": ep.Porta, "jarm": ei.JARM, "id": fmt.Sprintf("jarm/%s:%d/%s", e.host, ep.Porta, ei.IP)})
			}
		}
	}
	dati := map[string]any{"result": res}
	if len(jarm) > 0 {
		dati["jarm"] = jarm
	}
	switch {
	case e.errore != "":
		res["error"] = e.errore
		e.riga(0, "", "dns", "error", "", e.errore)
	case e.incompleto != "":
		res["incomplete"] = e.incompleto + ": findings non emessi, per non risolvere quelli aperti"
	default:
		fs := e.findings()
		for _, f := range fs {
			e.riga(f.Port, indirizziDi(f), f.Kind, "found", string(f.Severity), f.Title)
		}
		res["findings"] = len(fs)
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
	}
	render, _ := json.Marshal(map[string]any{"rows": e.righe})
	return plugincontract.Output{Data: dati, Render: render}
}

// pulisci accorcia gli errori di rete e toglie le URL.
func pulisci(err error) string {
	err = netguard.SenzaURL(err)
	s := err.Error()
	if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
		return s[i:]
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return "tempo scaduto"
	}
	if errors.Is(err, context.Canceled) {
		return "annullato"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "tempo scaduto"
	}
	return tronca(s, 300)
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func indirizziDi(f plugincontract.Finding) string {
	l, _ := f.Evidence["addresses"].([]string)
	return strings.Join(l, " ")
}
