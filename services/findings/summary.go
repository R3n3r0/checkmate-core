package findings

import (
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/accesso"
)

// Severities sono le gravità in ordine decrescente, come le mostra il
// riepilogo.
var Severities = []plugincontract.Severity{
	plugincontract.SeverityCritical, plugincontract.SeverityHigh, plugincontract.SeverityMedium,
	plugincontract.SeverityLow, plugincontract.SeverityInfo,
}

// severityOfRank è l'inverso di Severity.Rank.
func severityOfRank(r int) string {
	for _, s := range Severities {
		if s.Rank() == r {
			return string(s)
		}
	}
	return string(plugincontract.SeverityInfo)
}

// SeverityOfRank è severityOfRank per gli altri pacchetti.
func SeverityOfRank(r int) string { return severityOfRank(r) }

// OpenBySeverity conta i finding aperti e attivi per gravità: i rischi
// accettati e i falsi positivi hanno i loro contatori (Summary). Tutte le
// gravità sono presenti nella mappa, anche a zero.
func (s *Store) OpenBySeverity() (map[string]int64, error) { return s.openBySeverity(nil) }

func (s *Store) openBySeverity(acc *accesso.Accesso) (map[string]int64, error) {
	out := make(map[string]int64, len(Severities))
	for _, sev := range Severities {
		out[string(sev)] = 0
	}
	var rows []struct {
		Severity string
		N        int64
	}
	attivo, args := condAttivo(s.now())
	if err := s.limitaWorkflow(s.db.Model(&model.Finding{}), acc, "workflow_id").Select("severity, count(*) as n").
		Where("status = ?", model.FindingOpen).Where(attivo, args...).Group("severity").Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.Severity] = r.N
	}
	return out, nil
}

// RunsByStatus conta i run salvati per stato.
func (s *Store) RunsByStatus() (map[string]int64, error) {
	var rows []struct {
		Status string
		N      int64
	}
	if err := s.db.Model(&model.WorkflowRun{}).Select("status, count(*) as n").
		Group("status").Scan(&rows).Error; err != nil {
		return nil, err
	}
	out := make(map[string]int64, len(rows))
	for _, r := range rows {
		out[r.Status] = r.N
	}
	return out, nil
}

// Summary compone il riepilogo della console. plugins è il numero di plugin
// caricati nel registry, che il database non conosce.
func (s *Store) Summary(plugins int) (*dto.DashboardSummary, error) {
	return s.SummaryPer(plugins, nil)
}

// SummaryPer è Summary con i soli finding, run e workflow che acc vede.
// Il numero di host dell'inventario di prima degli asset è di tutti: con un
// accesso per team vale 0.
func (s *Store) SummaryPer(plugins int, acc *accesso.Accesso) (*dto.DashboardSummary, error) {
	out := &dto.DashboardSummary{Plugins: plugins, TopAssets: []dto.AssetSummary{}, RecentRuns: []dto.RecentRun{}}
	var err error
	if out.OpenBySeverity, err = s.openBySeverity(acc); err != nil {
		return nil, err
	}
	for _, n := range out.OpenBySeverity {
		out.OpenTotal += n
	}
	if err := s.limitaWorkflow(inRitardo(s.db.Model(&model.Finding{}), s.PoliticaSLA(), s.now()), acc, "workflow_id").
		Count(&out.OverdueTotal).Error; err != nil {
		return nil, err
	}

	// Rischi accettati e falsi positivi aperti: fuori dai contatori degli
	// aperti, contati a parte.
	conta := func(f Filter, n *int64) error { return s.filtered(f).Count(n).Error }
	if err := conta(Filter{Status: model.FindingOpen, Triage: string(model.TriageAcceptedRisk), Accesso: acc}, &out.AcceptedTotal); err != nil {
		return nil, err
	}
	if err := conta(Filter{Status: model.FindingOpen, Triage: string(model.TriageFalsePositive), Accesso: acc}, &out.FalsePositiveTotal); err != nil {
		return nil, err
	}
	if err := conta(Filter{Status: model.FindingOpen, ExpiresWithin: ExpiringDays, Accesso: acc}, &out.AcceptedExpiring30d); err != nil {
		return nil, err
	}

	// Gli utenti ragionano per host: 127.0.0.1, http://127.0.0.1:18765 e
	// http://127.0.0.1:18765/ sono una macchina sola, con tre endpoint. Come
	// i contatori, solo i finding attivi.
	open := Filter{Status: model.FindingOpen, Triage: TriageActive, Accesso: acc}
	if out.Assets, err = s.countHosts(open, false); err != nil {
		return nil, err
	}
	out.FindingHosts = out.Assets
	if err := s.filtered(open).Distinct("asset").Count(&out.Endpoints).Error; err != nil {
		return nil, err
	}

	since := s.now().Add(-24 * time.Hour)
	countEvents := func(t model.FindingEventType, n *int64) error {
		return s.limitaWorkflow(s.db.Model(&model.FindingEvent{}), acc, "workflow_id").
			Where("type = ? AND created_at >= ?", t, since).Count(n).Error
	}
	if err := countEvents(model.FindingEventNew, &out.NewLast24h); err != nil {
		return nil, err
	}
	if err := countEvents(model.FindingEventResolved, &out.ResolvedLast24h); err != nil {
		return nil, err
	}

	// Gli host più a rischio: prima la criticità che gli ha dato l'utente
	// (model.AssetMeta), poi la gravità massima, poi quanti finding aperti
	// hanno.
	top, err := s.hostRows(open, 10, 0, true)
	if err != nil {
		return nil, err
	}
	if out.TopAssets, err = s.assetSummariesWithMeta(top, acc); err != nil {
		return nil, err
	}

	var runs []model.WorkflowRun
	if err := s.limitaWorkflow(s.db.Model(&model.WorkflowRun{}), acc, "workflow_id").Order("id desc").Limit(10).Find(&runs).Error; err != nil {
		return nil, err
	}
	if len(runs) > 0 {
		ids := make([]uint, 0, len(runs))
		for _, r := range runs {
			ids = append(ids, r.WorkflowID)
		}
		var wfs []model.Workflow
		if err := s.db.Select("id, name").Where("id IN ?", ids).Find(&wfs).Error; err != nil {
			return nil, err
		}
		names := make(map[uint]string, len(wfs))
		for _, w := range wfs {
			names[w.ID] = w.Name
		}
		for _, r := range runs {
			out.RecentRuns = append(out.RecentRuns, dto.RecentRun{
				RunID: r.ID, WorkflowID: r.WorkflowID, WorkflowName: names[r.WorkflowID],
				Status: r.Status, CreatedAt: r.CreatedAt,
			})
		}
	}

	if acc == nil || acc.Tutto {
		if err := s.db.Model(&model.Host{}).Count(&out.Hosts).Error; err != nil {
			return nil, err
		}
	}
	wfs := s.db.Model(&model.Workflow{})
	if acc != nil && !acc.Tutto {
		wfs = wfs.Where("team IN ?", acc.Visibili())
	}
	if err := wfs.Count(&out.Workflows).Error; err != nil {
		return nil, err
	}
	return out, nil
}
