// Package slabreach implementa il nodo sla-breaches@builtin: emette come
// finding "sla-breach" i finding aperti oltre la scadenza della politica SLA
// (services/findings, SLA), così che un workflow possa avvisare dei ritardi
// con notify, jira-ticket o qualunque nodo che riceve finding.
//
// È un decoratore del registry come il nodo agente: gestisce da sé il suo ID
// e passa tutto il resto al registry.
//
// Il ciclo di vita dei ritardi è quello di ogni finding: la key è l'impronta
// del finding d'origine, quindi un ritardo nasce la prima volta che il nodo
// lo vede, resta aperto finché il finding d'origine è aperto e in ritardo, e
// si risolve al primo run riuscito in cui non lo è più (corretto, oppure
// la politica gli concede più tempo).
package slabreach

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/findings"
)

// Registro è ciò che il nodo usa del registry dei plugin, lo stesso insieme
// di agent.Registro: il decoratore può stare sotto l'agente.
type Registro interface {
	Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error)
	ManifestOf(id string) (plugincontract.Manifest, bool)
	Get(id string) (pluginhost.Entry, bool)
	List() []pluginhost.Entry
}

// Sorgente sono i finding in ritardo; findings.Store la soddisfa.
type Sorgente interface {
	Scaduti(f findings.Filter, limite int) ([]dto.FindingDTO, bool, error)
	PoliticaSLA() findings.SLA
}

// Executor decora il registry con il nodo sla-breaches.
type Executor struct {
	inner Registro
	// Findings va impostato dopo la creazione del servizio dei workflow,
	// che possiede lo store dei finding. nil = il nodo fallisce.
	Findings Sorgente
	// now è l'orologio; i test lo sostituiscono.
	now func() time.Time
}

// New decora il registry.
func New(inner Registro) *Executor {
	return &Executor{inner: inner, now: func() time.Time { return time.Now().UTC() }}
}

// Config è la config del nodo.
type Config struct {
	MinSeverity string `json:"min_severity"`
	WorkflowID  uint   `json:"workflow_id"`
	Kind        string `json:"kind"`
	Host        string `json:"host"`
	MaxFindings int    `json:"max_findings"`
}

// parseConfig decodifica e valida la config, rifiutando i campi sconosciuti.
func parseConfig(raw json.RawMessage) (Config, findings.Filter, int, error) {
	var c Config
	var f findings.Filter
	if t := bytes.TrimSpace(raw); len(t) > 0 && string(t) != "null" {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return c, f, 0, fmt.Errorf("config non valida: %w", err)
		}
	}
	if s := strings.ToLower(strings.TrimSpace(c.MinSeverity)); s != "" {
		sev := plugincontract.Severity(s)
		if !sev.Valid() {
			return c, f, 0, fmt.Errorf("min_severity %q non valida (info, low, medium, high, critical)", troncato(c.MinSeverity, 30))
		}
		f.MinSeverity = sev
	}
	f.WorkflowID = c.WorkflowID
	f.Kind = strings.TrimSpace(c.Kind)
	f.Host = strings.TrimSpace(c.Host)
	if len(f.Kind) > 100 || len(f.Host) > 255 {
		return c, f, 0, fmt.Errorf("kind o host troppo lunghi")
	}
	if f.Kind == findings.KindSLA {
		return c, f, 0, fmt.Errorf("kind %s: i ritardi non hanno a loro volta una scadenza", findings.KindSLA)
	}
	max := c.MaxFindings
	switch {
	case max == 0:
		max = DefaultMaxFindings
	case max < 1 || max > MaxFindings:
		return c, f, 0, fmt.Errorf("max_findings %d fuori scala (1-%d)", c.MaxFindings, MaxFindings)
	}
	return c, f, max, nil
}

// Execute esegue il nodo o, per ogni altro ID, delega al registry.
func (e *Executor) Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	if id != ID {
		return e.inner.Execute(ctx, id, in)
	}
	return e.esegui(ctx, in)
}

func (e *Executor) esegui(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	_, filtro, max, err := parseConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if e.Findings == nil {
		return plugincontract.Output{}, fmt.Errorf("storico dei finding non disponibile")
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, err
	}
	filtro.Accesso = findings.AccessoDelRun(ctx)
	scaduti, altri, err := e.Findings.Scaduti(filtro, max)
	if err != nil {
		// Il messaggio del database resta nel log dell'host: al run arriva
		// solo che la lettura è fallita.
		return plugincontract.Output{}, fmt.Errorf("lettura dei finding in ritardo fallita")
	}
	politica := e.Findings.PoliticaSLA()
	ora := e.now()

	perGravita := map[string]int{}
	for _, s := range findings.Severities {
		perGravita[string(s)] = 0
	}
	// Ogni ritardo porta con sé i metadati dell'host del finding d'origine.
	type ritardo struct {
		f plugincontract.Finding
		d dto.FindingDTO
	}
	fs := make([]ritardo, 0, len(scaduti))
	righe := make([]map[string]any, 0, len(scaduti))
	var piuVecchia *time.Time
	for _, d := range scaduti {
		f, ok := Ritardo(d, politica)
		if !ok {
			continue
		}
		fs = append(fs, ritardo{f, d})
		perGravita[d.Severity]++
		if piuVecchia == nil || d.DueAt.Before(*piuVecchia) {
			piuVecchia = d.DueAt
		}
		righe = append(righe, map[string]any{
			"asset": d.Asset, "severity": d.Severity, "title": d.Title, "kind": d.Kind,
			"workflow_id": d.WorkflowID, "finding_id": d.ID, "fingerprint": d.Fingerprint,
			"first_seen": d.FirstSeen.UTC().Format(time.RFC3339), "due_at": d.DueAt.UTC().Format(time.RFC3339),
			"days_overdue": int(ora.Sub(*d.DueAt).Hours() / 24),
			"owner":        d.Owner,
		})
	}
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].f.Severity.Rank() > fs[j].f.Severity.Rank() })

	sommario := map[string]any{
		"overdue": len(fs), "by_severity": perGravita, "policy": politica,
		"truncated": altri, "max_findings": max,
	}
	if piuVecchia != nil {
		sommario["oldest_due_at"] = piuVecchia.UTC().Format(time.RFC3339)
	}
	dati := map[string]any{PortResult: sommario}
	if altri {
		// Una lista parziale farebbe risolvere i ritardi rimasti fuori.
		sommario["warning"] = fmt.Sprintf("più di %d finding in ritardo: findings non emessa, i ritardi già aperti restano aperti. Restringi il filtro o alza max_findings", max)
	} else {
		// owner, tags e criticality per instradare a valle (list-ops where
		// owner equals ...): l'ingest li ignora, l'impronta non cambia.
		solo := make([]plugincontract.Finding, len(fs))
		for i, r := range fs {
			solo[i] = r.f
		}
		lista := plugincontract.FindingsData(solo)
		for i, r := range fs {
			findings.CampiAsset(lista[i].(map[string]any), r.d.Owner, r.d.Tags, r.d.Criticality)
		}
		dati[plugincontract.FindingsPort] = lista
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	return plugincontract.Output{Data: dati, Render: render}, nil
}
