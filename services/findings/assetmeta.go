package findings

import (
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"

	"gorm.io/gorm"
)

// I metadati di un host (model.AssetMeta: proprietario, tag, criticità)
// stanno in una tabella a parte e si uniscono per host quando si leggono i
// finding: non entrano nel fingerprint. I finding prodotti nel run arrivano
// ai plugin senza; li hanno solo quelli emessi dai nodi integrati che
// leggono lo storico (finding-events@builtin, sla-breaches@builtin), con
// CampiAsset.

// NoValue è il valore dei filtri owner e criticality che seleziona gli host
// senza proprietario o senza criticità (e i finding senza host).
const NoValue = "-"

// assetFiltered aggiunge a q i filtri sui metadati dell'host. Sono
// sottoquery su asset_meta per host: un finding senza metadati non ha tag,
// proprietario né criticità.
func (s *Store) assetFiltered(q *gorm.DB, f Filter) *gorm.DB {
	// Con un accesso per team contano solo i metadati degli asset che vede:
	// i filtri non devono dire niente degli asset degli altri team.
	meta := func() *gorm.DB { return limitaAsset(s.db.Model(&model.AssetMeta{}), f.Accesso).Select("host") }
	if f.Tag != "" {
		q = q.Where("host IN (?)", meta().Where("tags LIKE ? ESCAPE '!'", TagPattern(f.Tag)))
	}
	switch f.Owner {
	case "":
	case NoValue:
		q = q.Where("host NOT IN (?)", meta().Where("owner <> ?", ""))
	default:
		q = q.Where("host IN (?)", meta().Where("owner = ?", f.Owner))
	}
	switch f.Criticality {
	case "":
	case NoValue:
		q = q.Where("host NOT IN (?)", meta().Where("criticality_rank > ?", 0))
	default:
		q = q.Where("host IN (?)", meta().Where("criticality_rank >= ?", model.CriticalityRankOf(f.Criticality)))
	}
	return q
}

// MetaFor ritorna i metadati degli host indicati, per host. Gli host senza
// metadati (e "") non compaiono.
func (s *Store) MetaFor(hosts []string) (map[string]model.AssetMeta, error) {
	return s.metaPer(hosts, nil)
}

// limitaAsset tiene in q (su asset_meta) i soli asset che acc vede.
func limitaAsset(q *gorm.DB, acc *accesso.Accesso) *gorm.DB {
	if acc == nil || acc.Tutto {
		return q
	}
	return q.Where("team IN ?", acc.Visibili())
}

// metaPer è MetaFor con i soli asset che acc vede: gli host di un altro
// team risultano senza metadati.
func (s *Store) metaPer(hosts []string, acc *accesso.Accesso) (map[string]model.AssetMeta, error) {
	out := map[string]model.AssetMeta{}
	seen := map[string]bool{}
	uniq := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if h != "" && !seen[h] {
			seen[h] = true
			uniq = append(uniq, h)
		}
	}
	for start := 0; start < len(uniq); start += chunk {
		var rows []model.AssetMeta
		if err := limitaAsset(s.db.Model(&model.AssetMeta{}), acc).Where("host IN ?", uniq[start:min(start+chunk, len(uniq))]).Find(&rows).Error; err != nil {
			return nil, err
		}
		for _, r := range rows {
			out[r.Host] = r
		}
	}
	return out, nil
}

// CampiAsset aggiunge a m, un finding nella forma di
// plugincontract.FindingsData, i metadati del suo host: owner, tags e
// criticality, vuoti se l'host non ne ha (così un filtro a valle trova
// sempre il campo). Servono ai nodi a valle per instradare, per esempio
// list-ops con where owner equals team-web; l'ingest li ignora, non sono
// parte del finding.
func CampiAsset(m map[string]any, owner string, tags []string, criticality string) {
	lista := make([]any, len(tags))
	for i, t := range tags {
		lista[i] = t
	}
	m["owner"], m["tags"], m["criticality"] = owner, lista, criticality
}

// withMeta aggiunge proprietario, tag e criticità del loro host ai finding.
func (s *Store) withMeta(items []dto.FindingDTO, acc *accesso.Accesso) error {
	hosts := make([]string, 0, len(items))
	for _, it := range items {
		hosts = append(hosts, it.Host)
	}
	metas, err := s.metaPer(hosts, acc)
	if err != nil {
		return err
	}
	for i := range items {
		m := metas[items[i].Host]
		items[i].Owner, items[i].Tags, items[i].Criticality = m.Owner, SplitTags(m.Tags), m.Criticality
	}
	return nil
}

// assetSummariesWithMeta è assetSummaries con i metadati di ogni host.
func (s *Store) assetSummariesWithMeta(rows []hostRow, acc *accesso.Accesso) ([]dto.AssetSummary, error) {
	out := assetSummaries(rows)
	hosts := make([]string, 0, len(out))
	for _, a := range out {
		hosts = append(hosts, a.Asset)
	}
	metas, err := s.metaPer(hosts, acc)
	if err != nil {
		return nil, err
	}
	for i := range out {
		m := metas[out[i].Asset]
		out[i].Owner, out[i].Tags, out[i].Criticality = m.Owner, SplitTags(m.Tags), m.Criticality
	}
	return out, nil
}
