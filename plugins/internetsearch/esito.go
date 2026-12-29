package main

import (
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/enrich"
)

// esito e' cio' che una ricerca produce, per il sommario.
type esito struct {
	spesi      int
	residui    int
	piano      string
	perQuery   []map[string]any
	avvisi     []string
	completo   bool
	troncato   bool
	stimaTotal int
}

func (e *esito) avvisa(s string) {
	if len(e.avvisi) < maxAvvisi {
		e.avvisi = append(e.avvisi, s)
	}
}

func trasporto(t string) string {
	if strings.EqualFold(strings.TrimSpace(t), "udp") {
		return "udp"
	}
	return "tcp"
}

// protocolli riassume i servizi di un host di Censys: "HTTP/443, SSH/22".
func protocolli(servizi []censysServizio) string {
	var parti []string
	for _, s := range servizi {
		if len(parti) >= 5 {
			parti = append(parti, "…")
			break
		}
		if s.Porta > 0 && s.Porta <= 65535 {
			parti = append(parti, enrich.Tronca(s.Protocollo, 20)+"/"+strconv.Itoa(s.Porta))
		}
	}
	return strings.Join(parti, ", ")
}
