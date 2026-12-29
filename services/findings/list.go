package findings

import (
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"
)

// ordine della lista: prima i più gravi, poi i visti più di recente.
const listOrder = "severity_rank desc, last_seen desc, id desc"

// List ritorna una pagina di finding.
func (s *Store) List(f Filter) (dto.FindingPage, error) {
	page := dto.FindingPage{Items: []dto.FindingDTO{}}
	if err := s.filtered(f).Count(&page.Total).Error; err != nil {
		return page, err
	}
	p, ora := s.PoliticaSLA(), s.now()
	var rows []model.Finding
	if err := s.filtratoCon(f, p, ora).Order(listOrder).Limit(f.Size).Offset((f.Page - 1) * f.Size).
		Find(&rows).Error; err != nil {
		return page, err
	}
	for i := range rows {
		page.Items = append(page.Items, conScadenza(ToDTO(&rows[i]), p, ora))
	}
	return page, s.withMeta(page.Items, f.Accesso)
}

// Each chiama fn per ogni finding che rispetta f (ignorando la paginazione),
// nell'ordine della lista e al massimo per limit righe. Legge a blocchi, così
// un export grande non sta tutto in memoria.
func (s *Store) Each(f Filter, limit int, fn func(dto.FindingDTO) error) error {
	const batch = 1000
	p, ora := s.PoliticaSLA(), s.now()
	for offset := 0; offset < limit; offset += batch {
		var rows []model.Finding
		if err := s.filtratoCon(f, p, ora).Order(listOrder).Limit(min(batch, limit-offset)).Offset(offset).
			Find(&rows).Error; err != nil {
			return err
		}
		items := make([]dto.FindingDTO, 0, len(rows))
		for i := range rows {
			items = append(items, conScadenza(ToDTO(&rows[i]), p, ora))
		}
		if err := s.withMeta(items, f.Accesso); err != nil {
			return err
		}
		for _, it := range items {
			if err := fn(it); err != nil {
				return err
			}
		}
		if len(rows) < batch {
			return nil
		}
	}
	return nil
}

// Get ritorna un finding con la sua storia, dal più recente. Se non esiste
// l'errore è gorm.ErrRecordNotFound.
func (s *Store) Get(id uint) (*dto.FindingDetailDTO, error) { return s.GetPer(id, nil) }

// GetPer è Get con i metadati dell'host solo se acc vede l'asset. Che acc
// veda il finding lo controlla il chiamante.
func (s *Store) GetPer(id uint, acc *accesso.Accesso) (*dto.FindingDetailDTO, error) {
	var row model.Finding
	if err := s.db.First(&row, id).Error; err != nil {
		return nil, err
	}
	var events []model.FindingEvent
	if err := s.db.Where("finding_id = ?", id).Order("id desc").Find(&events).Error; err != nil {
		return nil, err
	}
	out := &dto.FindingDetailDTO{FindingDTO: conScadenza(ToDTO(&row), s.PoliticaSLA(), s.now()), Events: make([]dto.FindingEventDTO, 0, len(events))}
	var err error
	if out.Comments, err = s.comments(id); err != nil {
		return nil, err
	}
	one := []dto.FindingDTO{out.FindingDTO}
	if err := s.withMeta(one, acc); err != nil {
		return nil, err
	}
	out.FindingDTO = one[0]
	for i := range events {
		out.Events = append(out.Events, EventDTO(&events[i]))
	}
	return out, nil
}

// Events ritorna gli ultimi eventi, dal più recente. workflowID 0 e since nil
// non filtrano.
func (s *Store) Events(workflowID uint, since *time.Time, limit int) ([]dto.FindingEventDTO, error) {
	return s.EventsPer(workflowID, since, limit, nil)
}

// EventsPer è Events con i soli eventi dei workflow che acc vede.
func (s *Store) EventsPer(workflowID uint, since *time.Time, limit int, acc *accesso.Accesso) ([]dto.FindingEventDTO, error) {
	if limit <= 0 {
		limit = DefaultEventsLimit
	}
	limit = min(limit, MaxEventsLimit)
	q := s.limitaWorkflow(s.db.Model(&model.FindingEvent{}), acc, "workflow_id")
	if workflowID != 0 {
		q = q.Where("workflow_id = ?", workflowID)
	}
	if since != nil {
		q = q.Where("created_at >= ?", since.UTC())
	}
	var events []model.FindingEvent
	if err := q.Order("id desc").Limit(limit).Find(&events).Error; err != nil {
		return nil, err
	}
	out := make([]dto.FindingEventDTO, 0, len(events))
	for i := range events {
		out = append(out, EventDTO(&events[i]))
	}
	return out, nil
}
