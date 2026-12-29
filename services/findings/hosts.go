package findings

import (
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

// MaxHostEndpoints è il massimo di asset elencati per host in
// GET /api/findings/hosts; endpoints_total li conta tutti.
const MaxHostEndpoints = 20

// hostOrder è l'ordine delle classifiche per host: prima la gravità massima,
// poi quanti finding ha, poi il nome. Gli alias in ORDER BY valgono su
// SQLite, MySQL e Postgres.
const hostOrder = "max_rank desc, cnt desc, host asc"

// criticalityJoin unisce ai finding la criticità del loro host. La tabella
// derivata rinomina le colonne: con un join diretto "host" sarebbe ambigua
// nelle condizioni di filtered, che non qualificano le colonne.
const criticalityJoin = "LEFT JOIN (SELECT host AS meta_host, criticality_rank AS meta_rank FROM asset_meta) am ON am.meta_host = findings.host"

// criticalityJoinTeam è criticalityJoin con i soli asset dei team dati.
const criticalityJoinTeam = "LEFT JOIN (SELECT host AS meta_host, criticality_rank AS meta_rank FROM asset_meta WHERE team IN ?) am ON am.meta_host = findings.host"

// hostRow è una riga del raggruppamento per host.
type hostRow struct {
	Host    string
	Cnt     int64
	MaxRank int
	Eps     int64
	LastAt  dbTime
	// CritRank è la criticità dell'host, solo con byCriticality.
	CritRank int
}

// hostRows raggruppa per host i finding che rispettano f, nell'ordine di
// hostOrder; con byCriticality prima per criticità dell'host (le non
// assegnate in fondo). limit <= 0 non limita.
func (s *Store) hostRows(f Filter, limit, offset int, byCriticality bool) ([]hostRow, error) {
	q := s.filtered(f)
	sel, order := "host, count(*) as cnt, max(severity_rank) as max_rank, count(distinct asset) as eps, max(last_seen) as last_at", hostOrder
	if byCriticality {
		if f.Accesso != nil && !f.Accesso.Tutto {
			q = q.Joins(criticalityJoinTeam, f.Accesso.Visibili())
		} else {
			q = q.Joins(criticalityJoin)
		}
		sel += ", coalesce(max(am.meta_rank), 0) as crit_rank"
		order = "crit_rank desc, " + hostOrder
	}
	q = q.Select(sel).Group("host").Order(order)
	if limit > 0 {
		q = q.Limit(limit)
	}
	if offset > 0 {
		q = q.Offset(offset)
	}
	var rows []hostRow
	err := q.Scan(&rows).Error
	return rows, err
}

// assetSummaries converte le righe nel formato della classifica, senza i
// metadati dell'host (vedi assetSummariesWithMeta).
func assetSummaries(rows []hostRow) []dto.AssetSummary {
	out := make([]dto.AssetSummary, 0, len(rows))
	for _, r := range rows {
		out = append(out, dto.AssetSummary{Asset: r.Host, Open: r.Cnt, MaxSeverity: severityOfRank(r.MaxRank), Endpoints: r.Eps, Tags: []string{}})
	}
	return out
}

// countHosts conta gli host distinti dei finding che rispettano f; con
// withEmpty conta anche il gruppo dei finding senza host.
func (s *Store) countHosts(f Filter, withEmpty bool) (int64, error) {
	q := s.filtered(f)
	if !withEmpty {
		q = q.Where("host <> ?", "")
	}
	var n int64
	err := q.Distinct("host").Count(&n).Error
	return n, err
}

// Hosts ritorna una pagina dei finding raggruppati per host, dal più a
// rischio. Valgono i filtri della lista (stato, gravità, workflow, ricerca…).
func (s *Store) Hosts(f Filter) (dto.HostPage, error) {
	page := dto.HostPage{Items: []dto.HostSummary{}}
	var err error
	if page.Total, err = s.countHosts(f, true); err != nil {
		return page, err
	}
	rows, err := s.hostRows(f, f.Size, (f.Page-1)*f.Size, false)
	if err != nil || len(rows) == 0 {
		return page, err
	}
	names := make([]string, 0, len(rows))
	index := make(map[string]int, len(rows))
	for i, r := range rows {
		names = append(names, r.Host)
		index[r.Host] = i
		item := dto.HostSummary{
			Host: r.Host, Open: r.Cnt, MaxSeverity: severityOfRank(r.MaxRank),
			BySeverity: make(map[string]int64, len(Severities)), Endpoints: []string{}, Tags: []string{},
			EndpointsTotal: r.Eps, LastSeen: r.LastAt.Time,
		}
		for _, sev := range Severities {
			item.BySeverity[string(sev)] = 0
		}
		page.Items = append(page.Items, item)
	}

	var bySev []struct {
		Host     string
		Severity string
		N        int64
	}
	if err := s.filtered(f).Where("host IN ?", names).Select("host, severity, count(*) as n").
		Group("host, severity").Scan(&bySev).Error; err != nil {
		return page, err
	}
	for _, r := range bySev {
		if i, ok := index[r.Host]; ok {
			page.Items[i].BySeverity[r.Severity] = r.N
		}
	}

	// Conteggi per triage, con lo stato effettivo: i rischi accettati
	// scaduti (non ancora riscritti da ScadiTriage) passano a none. Due
	// query semplici invece di un CASE nel GROUP BY.
	ora := s.now()
	for i := range page.Items {
		page.Items[i].ByTriage = make(map[string]int64, len(model.TriageStates))
		for _, st := range model.TriageStates {
			page.Items[i].ByTriage[string(st)] = 0
		}
	}
	var byTriage []struct {
		Host        string
		TriageState string
		N           int64
	}
	if err := s.filtratoCon(f, s.politicaPer(f), ora).Where("host IN ?", names).Select("host, triage_state, count(*) as n").
		Group("host, triage_state").Scan(&byTriage).Error; err != nil {
		return page, err
	}
	for _, r := range byTriage {
		if i, ok := index[r.Host]; ok {
			page.Items[i].ByTriage[string(statoEffettivo(model.TriageState(r.TriageState), nil, ora))] += r.N
		}
	}
	var scaduti []struct {
		Host string
		N    int64
	}
	if err := s.filtratoCon(f, s.politicaPer(f), ora).Where("host IN ?", names).
		Where("triage_state = ? AND triage_expires_at <= ?", model.TriageAcceptedRisk, ora.UTC()).
		Select("host, count(*) as n").Group("host").Scan(&scaduti).Error; err != nil {
		return page, err
	}
	for _, r := range scaduti {
		if i, ok := index[r.Host]; ok {
			page.Items[i].ByTriage[string(model.TriageAcceptedRisk)] -= r.N
			page.Items[i].ByTriage[string(model.TriageNone)] += r.N
		}
	}

	var eps []struct {
		Host  string
		Asset string
	}
	if err := s.filtered(f).Where("host IN ?", names).Distinct("host", "asset").
		Order("host asc, asset asc").Scan(&eps).Error; err != nil {
		return page, err
	}
	for _, e := range eps {
		if i, ok := index[e.Host]; ok && len(page.Items[i].Endpoints) < MaxHostEndpoints {
			page.Items[i].Endpoints = append(page.Items[i].Endpoints, e.Asset)
		}
	}

	metas, err := s.metaPer(names, f.Accesso)
	if err != nil {
		return page, err
	}
	for host, m := range metas {
		it := &page.Items[index[host]]
		it.AssetID, it.Owner, it.Tags, it.Criticality = m.ID, m.Owner, SplitTags(m.Tags), m.Criticality
	}
	return page, nil
}
