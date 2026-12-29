package main

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

func (a *analisi) costruisciFinding() {
	asset := Origine(a.finale)
	_, porta := hostPorta(a.finale)
	for _, t := range a.tecnol {
		titolo := "Tecnologia: " + t.Etichetta
		if t.Versione != "" {
			titolo += " " + t.Versione
		}
		ev := map[string]any{
			"technology": t.Nome, "version": t.Versione, "categories": t.Categorie,
			"confidence": t.Confidenza, "sources": t.Fonti, "final_url": Pulita(a.finale),
			"ruleset": a.tab.Versione,
		}
		if c := t.CPE23(); c != "" {
			ev["cpe"] = c
		}
		f := plugincontract.Finding{
			Asset: asset, Kind: kindTecnologia, Key: t.Nome, Severity: plugincontract.SeverityInfo,
			Title:  titolo,
			Detail: "Tecnologia riconosciuta da " + strings.Join(t.Fonti, ", ") + ". Versione e tecnologia sono dedotte: verificare con l'inventario. Una versione rivelata aiuta a scegliere gli exploit.",
			Port:   porta, Protocol: "tcp", Evidence: ev,
		}
		if f.Normalize() {
			a.findings = append(a.findings, f)
		}

		e := a.eolEsiti[t.Nome]
		if e == nil || e["eol"] != true {
			continue
		}
		giorni, _ := e["days_past_eol"].(int)
		sev := plugincontract.SeverityMedium
		if giorni > unAnno {
			sev = plugincontract.SeverityHigh
		}
		prodotto, ciclo := e["product"].(string), e["cycle"].(string)
		data, _ := e["eol_date"].(string)
		titoloEOL := fmt.Sprintf("%s %s fuori supporto", t.Etichetta, t.Versione)
		if data != "" {
			titoloEOL += " dal " + data
		}
		dettaglio := fmt.Sprintf("Il ciclo %s di %s non riceve più aggiornamenti di sicurezza", ciclo, t.Etichetta)
		if giorni > 0 {
			dettaglio += fmt.Sprintf(" da %d giorni", giorni)
		}
		dettaglio += ": le vulnerabilità scoperte dopo la fine del supporto non vengono corrette. Aggiornare a un ciclo supportato."
		if ult, _ := e["latest"].(string); ult != "" {
			dettaglio += " Ultima versione del ciclo: " + ult + "."
		}
		if e["extended_only"] == true {
			dettaglio += " Il ciclo ha ancora un supporto esteso a pagamento: se è attivo il rischio è minore."
		}
		evEOL := map[string]any{
			"product": prodotto, "cycle": ciclo, "version": t.Versione, "eol_date": data, "days_past_eol": giorni,
			"extended_only": e["extended_only"], "latest": e["latest"], "eol_source": e["origin"],
			"technology": t.Nome, "confidence": t.Confidenza, "final_url": Pulita(a.finale),
		}
		if c := t.CPE23(); c != "" {
			evEOL["cpe"] = c
		}
		fe := plugincontract.Finding{
			Asset: asset, Kind: kindEOL, Key: prodotto + "/" + ciclo, Severity: sev,
			Title: titoloEOL, Detail: dettaglio, Port: porta, Protocol: "tcp", Evidence: evEOL,
			References: []string{"https://endoflife.date/" + prodotto},
		}
		if fe.Normalize() {
			a.findings = append(a.findings, fe)
		}
	}
}
