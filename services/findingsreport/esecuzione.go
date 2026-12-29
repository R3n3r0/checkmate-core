package findingsreport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/report"
)

// errLettura è l'errore che arriva al run quando il database non risponde:
// il messaggio del database resta nel log dell'host.
var errLettura = errors.New("lettura dei finding per il report fallita")

func (e *Executor) esegui(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	imp, err := parseConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if e.Findings == nil {
		return plugincontract.Output{}, fmt.Errorf("storico dei finding non disponibile")
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, err
	}
	src := e.Findings

	// Il filtro del report; RisoltiDal si calcola qui perché dipende
	// dall'istante del run.
	ora := e.now()
	filtro := imp.filtro
	// Un workflow di un team riporta solo i finding del team e dei comuni.
	filtro.Accesso = findings.AccessoDelRun(ctx)
	if imp.risoltiGiorni > 0 {
		dal := ora.AddDate(0, 0, -imp.risoltiGiorni)
		filtro.RisoltiDal = &dal
	}
	data, err := src.Report(filtro)
	if err != nil {
		return plugincontract.Output{}, errLettura
	}

	r := riepilogo{titolo: imp.titolo, generato: ora, confronto: imp.confronto, data: data}
	if r.trend, err = src.Trend(filtro, imp.confronto); err != nil {
		return plugincontract.Output{}, errLettura
	}
	inizio := ora.AddDate(0, 0, -imp.confronto)
	if r.nuovi, err = src.ContaEventi(filtro, model.FindingEventNew, inizio, ora); err != nil {
		return plugincontract.Output{}, errLettura
	}
	if r.nuoviPrima, err = src.ContaEventi(filtro, model.FindingEventNew, inizio.AddDate(0, 0, -imp.confronto), inizio); err != nil {
		return plugincontract.Output{}, errLettura
	}
	if r.risolti, err = src.ContaEventi(filtro, model.FindingEventResolved, inizio, ora); err != nil {
		return plugincontract.Output{}, errLettura
	}
	inRitardo := filtro
	inRitardo.Status, inRitardo.Overdue, inRitardo.RisoltiDal = model.FindingOpen, true, nil
	if r.ritardi, err = src.Conta(inRitardo); err != nil {
		return plugincontract.Output{}, errLettura
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, err
	}

	// L'HTML e il PDF elencano al massimo max_findings finding: il report
	// dice da solo che è troncato (i totali contano tutto).
	if len(data.Findings) > imp.maxFinding {
		data.Findings = data.Findings[:imp.maxFinding]
	}
	doc := report.Build(data, imp.titolo)
	r.filtri = doc.Filters

	var avvisi []string
	dati := map[string]any{}
	var html bytes.Buffer
	if err := report.WriteHTML(&html, doc); err != nil {
		return plugincontract.Output{}, fmt.Errorf("composizione del report HTML fallita: %w", err)
	}
	if html.Len() > imp.maxByte {
		avvisi = append(avvisi, fmt.Sprintf("report HTML di %d byte oltre max_attachment_bytes (%d): html non emessa. Restringi i filtri o abbassa max_findings", html.Len(), imp.maxByte))
	} else {
		dati[PortHTML] = html.String()
	}

	allegato, avviso, err := e.allegato(imp, filtro, doc, data, html.Bytes())
	if err != nil {
		return plugincontract.Output{}, err
	}
	if avviso != "" {
		avvisi = append(avvisi, avviso)
	}
	if allegato != nil {
		dati[PortAttachment] = allegato
	}

	md := r.markdown()
	dati[PortReport] = md
	dati[PortAlert] = map[string]any{
		"title":    fmt.Sprintf("%s: %d finding aperti", imp.titolo, r.apertiOra()),
		"severity": r.gravitaMassima(),
		"summary":  md,
	}
	sommario := r.sommario()
	sommario["attachment_format"] = imp.formato
	if allegato != nil {
		sommario["attachment_bytes"] = allegato["size"]
	}
	if len(avvisi) > 0 {
		sommario["warning"] = strings.Join(avvisi, "; ")
	}
	dati[PortResult] = sommario

	render, _ := json.Marshal(map[string]any{"text": md})
	return plugincontract.Output{Data: dati, Render: render}, nil
}
