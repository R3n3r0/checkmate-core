package main

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// Esito e' il risultato di una sonda.
type Esito struct {
	Servizio string
	Porta    int
	Stato    string
	// Versione del servizio, se dichiarata.
	Versione string
	// Nota spiega lo stato: cosa ha risposto il servizio.
	Nota string
	// Gravita, se valorizzata, sostituisce quella di default del servizio
	// per lo stato esposto (es. MongoDB senza listDatabases).
	Gravita  plugincontract.Severity
	Evidenza map[string]any
}

func (e Esito) mappa() map[string]any {
	m := map[string]any{"service": e.Servizio, "port": e.Porta, "status": e.Stato}
	if e.Versione != "" {
		m["version"] = e.Versione
	}
	if e.Nota != "" {
		m["detail"] = e.Nota
	}
	return m
}

// Sonda esegue le sonde in parallelo (al massimo 4 alla volta), ognuna con il
// proprio timeout.
func Sonda(ctx context.Context, host string, sonde []sondaScelta, timeout time.Duration) []Esito {
	esiti := make([]Esito, len(sonde))
	sem := make(chan struct{}, parallelismo)
	var wg sync.WaitGroup
	for i, s := range sonde {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				esiti[i] = Esito{Servizio: s.Nome, Porta: s.PortaEff, Stato: statoErrore, Nota: "tempo scaduto prima della sonda"}
				return
			}
			defer func() { <-sem }()
			sctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			e := s.Sonda(sctx, host, s.PortaEff)
			e.Servizio, e.Porta = s.Nome, s.PortaEff
			esiti[i] = e
		}()
	}
	wg.Wait()
	return esiti
}

// Valuta trasforma gli esiti in righe e finding. raggiungibile e' true se
// almeno una sonda ha avuto una risposta certa dall'host.
func Valuta(host string, esiti []Esito) ([]map[string]any, []plugincontract.Finding, bool) {
	righe := []map[string]any{}
	findings := []plugincontract.Finding{}
	raggiungibile := false
	for _, e := range esiti {
		s := Servizi[indiceServizi[e.Servizio]]
		switch e.Stato {
		case statoEsposto, statoAuth, statoRilevato, statoChiuso, statoAltro:
			raggiungibile = true
		}
		riga := map[string]any{"service": e.Servizio, "port": e.Porta, "status": e.Stato, "severity": "", "version": e.Versione, "detail": e.Nota}
		if f, ok := findingDi(host, s, e); ok {
			riga["severity"] = string(f.Severity)
			findings = append(findings, f)
		}
		righe = append(righe, riga)
	}
	sort.SliceStable(findings, func(i, j int) bool { return findings[i].Key < findings[j].Key })
	return righe, findings, raggiungibile
}

func findingDi(host string, s Servizio, e Esito) (plugincontract.Finding, bool) {
	var sev plugincontract.Severity
	var titolo, dettaglio string
	versione := ""
	if e.Versione != "" {
		versione = " " + e.Versione
	}
	luogo := fmt.Sprintf("%d/tcp", e.Porta)
	switch e.Stato {
	case statoEsposto:
		sev = s.Gravita
		if e.Gravita != "" {
			sev = e.Gravita
		}
		titolo = fmt.Sprintf("%s%s accessibile senza autenticazione su %s", s.Titolo, versione, luogo)
		dettaglio = e.Nota + ". " + s.Rimedio
	case statoAuth:
		sev = plugincontract.SeverityInfo
		titolo = fmt.Sprintf("%s%s esposto su %s, richiede autenticazione", s.Titolo, versione, luogo)
		dettaglio = e.Nota + ". Il servizio e' raggiungibile ma chiede credenziali: verificare che debba esserlo da questa rete."
	case statoRilevato:
		sev = plugincontract.SeverityInfo
		if e.Gravita != "" {
			sev = e.Gravita
		}
		titolo = fmt.Sprintf("%s%s esposto su %s", s.Titolo, versione, luogo)
		dettaglio = e.Nota + ". " + s.Rimedio
	default:
		return plugincontract.Finding{}, false
	}
	ev := map[string]any{"status": e.Stato}
	if e.Versione != "" {
		ev["version"] = e.Versione
	}
	for k, v := range e.Evidenza {
		ev[k] = v
	}
	f := plugincontract.Finding{
		Asset: host, Kind: kindDB, Key: s.Nome + "/" + strconv.Itoa(e.Porta), Severity: sev,
		Title: titolo, Detail: dettaglio, Port: e.Porta, Protocol: "tcp",
		Evidence: ev, References: s.Riferim,
	}
	return f, f.Normalize()
}
