package findings

import (
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

// Limiti del report.
const (
	// MaxReportFindings è il massimo di finding (e di righe della tabella
	// degli asset) in un report: oltre, il report dice che è troncato.
	MaxReportFindings = 5000
	// ReportWindow è la finestra di "nuovi" e "risolti" del riepilogo.
	ReportWindow = 7 * 24 * time.Hour
)

// ReportData è quanto serve a comporre un report: i finding che rispettano
// i filtri (al massimo MaxReportFindings, dal più grave) e i totali, che
// invece contano tutto l'insieme filtrato.
type ReportData struct {
	GeneratedAt time.Time
	Filter      Filter
	// WorkflowName è il nome del workflow del filtro workflow_id, se esiste.
	WorkflowName string

	// Total è il numero di finding che rispettano i filtri; Findings ne
	// contiene al massimo MaxReportFindings.
	Total    int64
	Findings []dto.FindingDTO

	BySeverity map[string]int64
	// AssetsTotal conta gli host distinti (HostOf; i finding senza host
	// fanno un gruppo a sé, con Asset vuoto); Assets ne contiene al massimo
	// MaxReportFindings, dal più a rischio, con Asset = host.
	// EndpointsTotal conta gli asset distinti.
	AssetsTotal    int64
	EndpointsTotal int64
	Assets         []dto.AssetSummary

	// Eventi new e resolved negli ultimi 7 giorni sui finding che
	// rispettano i filtri, a prescindere dallo stato attuale.
	NewLastWeek      int64
	ResolvedLastWeek int64

	Sources []ReportSource
}

// Truncated dice se il report mostra solo una parte dei finding.
func (r *ReportData) Truncated() bool { return int64(len(r.Findings)) < r.Total }

// ReportSource è un nodo (un plugin dentro un workflow) che ha prodotto
// finding del report. NodeID 0 sono i finding salvati prima che si
// registrasse il nodo; Missing i nodi che il workflow non ha più.
type ReportSource struct {
	WorkflowID   uint
	WorkflowName string
	NodeID       uint
	NodeName     string
	PluginID     string
	Missing      bool
	Findings     int64
}

// Report raccoglie i dati del report dei finding che rispettano f (la
// paginazione è ignorata).
func (s *Store) Report(f Filter) (*ReportData, error) {
	out := &ReportData{GeneratedAt: s.now().UTC(), Filter: f, Findings: []dto.FindingDTO{}, Assets: []dto.AssetSummary{}}

	if f.WorkflowID != 0 {
		var wf model.Workflow
		// Il nome di un workflow fuori dal perimetro non va nel report.
		if err := s.limitaWorkflow(s.db.Model(&model.Workflow{}), f.Accesso, "id").Select("id, name").
			Where("id = ?", f.WorkflowID).Limit(1).Find(&wf).Error; err != nil {
			return nil, err
		}
		out.WorkflowName = wf.Name
	}

	if err := s.filtered(f).Count(&out.Total).Error; err != nil {
		return nil, err
	}
	if err := s.Each(f, MaxReportFindings, func(d dto.FindingDTO) error {
		out.Findings = append(out.Findings, d)
		return nil
	}); err != nil {
		return nil, err
	}

	out.BySeverity = make(map[string]int64, len(Severities))
	for _, sev := range Severities {
		out.BySeverity[string(sev)] = 0
	}
	var bySev []struct {
		Severity string
		N        int64
	}
	if err := s.filtered(f).Select("severity, count(*) as n").Group("severity").Scan(&bySev).Error; err != nil {
		return nil, err
	}
	for _, r := range bySev {
		out.BySeverity[r.Severity] = r.N
	}

	// La tabella raggruppa per host, compreso il gruppo dei finding senza
	// host (Asset vuoto), che quindi conta in AssetsTotal.
	var err error
	if out.AssetsTotal, err = s.countHosts(f, true); err != nil {
		return nil, err
	}
	if err := s.filtered(f).Distinct("asset").Count(&out.EndpointsTotal).Error; err != nil {
		return nil, err
	}
	rows, err := s.hostRows(f, MaxReportFindings, 0, false)
	if err != nil {
		return nil, err
	}
	if out.Assets, err = s.assetSummariesWithMeta(rows, f.Accesso); err != nil {
		return nil, err
	}

	// Gli eventi contano a prescindere dallo stato: con il filtro di default
	// (aperti) i risolti della settimana sarebbero sempre zero.
	anyStatus := f
	anyStatus.Status = ""
	ids := s.filtered(anyStatus).Select("id")
	since := out.GeneratedAt.Add(-ReportWindow)
	countEvents := func(t model.FindingEventType, n *int64) error {
		return s.db.Model(&model.FindingEvent{}).
			Where("type = ? AND created_at >= ? AND finding_id IN (?)", t, since, ids).Count(n).Error
	}
	if err := countEvents(model.FindingEventNew, &out.NewLastWeek); err != nil {
		return nil, err
	}
	if err := countEvents(model.FindingEventResolved, &out.ResolvedLastWeek); err != nil {
		return nil, err
	}

	sources, err := s.reportSources(f)
	if err != nil {
		return nil, err
	}
	out.Sources = sources
	return out, nil
}
