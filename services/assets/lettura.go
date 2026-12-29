package assets

import (
	"errors"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/findings"
	"gorm.io/gorm"
)

// toDTO converte la riga; Open e MaxSeverity li aggiunge withOpen.
func toDTO(m *model.AssetMeta) dto.AssetDTO {
	return dto.AssetDTO{
		ID: m.ID, Host: m.Host, Owner: m.Owner, Tags: findings.SplitTags(m.Tags), Criticality: m.Criticality,
		Notes: m.Notes, Team: m.Team, UpdatedBy: m.UpdatedBy, CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt,
		Status: m.Status, Source: m.Source, FirstSeen: m.FirstSeen, LastSeen: m.LastSeen,
	}
}

// withOpen aggiunge a ogni asset quanti finding aperti ha e la loro
// gravità massima; con un accesso per team, solo i finding dei workflow che
// vede.
func (s *Store) withOpen(items []dto.AssetDTO, acc *accesso.Accesso) error {
	index := make(map[string]int, len(items))
	hosts := make([]string, 0, len(items))
	for i, it := range items {
		index[it.Host] = i
		hosts = append(hosts, it.Host)
	}
	const chunk = 200
	for start := 0; start < len(hosts); start += chunk {
		var rows []struct {
			Host    string
			N       int64
			MaxRank int
		}
		q := s.db.Model(&model.Finding{})
		if acc != nil && !acc.Tutto {
			q = q.Where("workflow_id IN (?)", s.db.Model(&model.Workflow{}).Select("id").Where("team IN ?", acc.Visibili()))
		}
		if err := q.Select("host, count(*) as n, max(severity_rank) as max_rank").
			Where("status = ? AND host IN ?", model.FindingOpen, hosts[start:min(start+chunk, len(hosts))]).
			Group("host").Scan(&rows).Error; err != nil {
			return err
		}
		for _, r := range rows {
			if i, ok := index[r.Host]; ok {
				items[i].Open = r.N
				items[i].MaxSeverity = findings.SeverityOfRank(r.MaxRank)
			}
		}
	}
	return nil
}

// List ritorna una pagina di asset, dal più critico e poi per host.
func (s *Store) List(f Filter) (dto.AssetPage, error) {
	page := dto.AssetPage{Items: []dto.AssetDTO{}}
	if err := s.filtered(f).Count(&page.Total).Error; err != nil {
		return page, err
	}
	var rows []model.AssetMeta
	if err := s.filtered(f).Order("criticality_rank desc, host asc").Limit(f.Size).Offset((f.Page - 1) * f.Size).
		Find(&rows).Error; err != nil {
		return page, err
	}
	for i := range rows {
		page.Items = append(page.Items, toDTO(&rows[i]))
	}
	return page, s.withOpen(page.Items, f.Accesso)
}

func (s *Store) load(db *gorm.DB, id uint) (*model.AssetMeta, error) {
	var m model.AssetMeta
	if err := db.First(&m, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &m, nil
}

func (s *Store) one(m *model.AssetMeta) (dto.AssetDTO, error) { return s.onePer(m, nil) }

func (s *Store) onePer(m *model.AssetMeta, acc *accesso.Accesso) (dto.AssetDTO, error) {
	items := []dto.AssetDTO{toDTO(m)}
	if err := s.withOpen(items, acc); err != nil {
		return dto.AssetDTO{}, err
	}
	return items[0], nil
}

// Get ritorna un asset per ID.
func (s *Store) Get(id uint) (dto.AssetDTO, error) { return s.GetPer(id, nil) }

// GetPer è Get con i finding aperti contati nel perimetro di acc. Che acc
// veda l'asset lo controlla il chiamante.
func (s *Store) GetPer(id uint, acc *accesso.Accesso) (dto.AssetDTO, error) {
	m, err := s.load(s.db, id)
	if err != nil {
		return dto.AssetDTO{}, err
	}
	return s.onePer(m, acc)
}

// PerHost ritorna i metadati salvati degli host indicati (già normalizzati
// con findings.HostOf), per host. Gli host senza metadati non compaiono.
func (s *Store) PerHost(hosts []string) (map[string]model.AssetMeta, error) {
	out := map[string]model.AssetMeta{}
	for start := 0; start < len(hosts); start += chunk {
		var rows []model.AssetMeta
		if err := s.db.Where("host IN ?", hosts[start:min(start+chunk, len(hosts))]).Find(&rows).Error; err != nil {
			return nil, err
		}
		for _, r := range rows {
			out[r.Host] = r
		}
	}
	return out, nil
}
