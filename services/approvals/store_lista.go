package approvals

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"

	"gorm.io/gorm"
)

// Filtro seleziona le richieste da elencare.
type Filtro struct {
	// Stato: "" = tutte, altrimenti uno di model.ApprovalStatus.
	Stato      model.ApprovalStatus
	WorkflowID uint
	RunID      uint
	Limite     int
	// Accesso, se non nil, tiene le sole richieste dei workflow che vede.
	Accesso *accesso.Accesso
}

// perimetro tiene in q le richieste dei workflow che acc vede.
func (s *Store) perimetro(q *gorm.DB, acc *accesso.Accesso) *gorm.DB {
	if acc == nil || acc.Tutto {
		return q
	}
	return q.Where("workflow_id IN (?)", s.db.Model(&model.Workflow{}).Select("id").Where("team IN ?", acc.Visibili())).
		Where("workflow_id NOT IN (?)", accesso.ComuniConDatiDiTutti(s.db))
}

// MaxElenco è il massimo di richieste in un elenco.
const MaxElenco = 500

// Lista elenca le richieste, dalla più recente; le aperte che scadono prima
// stanno in cima quando si chiedono solo le aperte.
func (s *Store) Lista(f Filtro) ([]model.Approval, error) {
	q := s.perimetro(s.db.Model(&model.Approval{}), f.Accesso)
	if f.Stato != "" {
		q = q.Where("status = ?", f.Stato)
	}
	if f.WorkflowID != 0 {
		q = q.Where("workflow_id = ?", f.WorkflowID)
	}
	if f.RunID != 0 {
		q = q.Where("run_id = ? OR origin_run_id = ?", f.RunID, f.RunID)
	}
	if f.Stato == model.ApprovalPending {
		q = q.Order("expires_at asc").Order("id asc")
	} else {
		q = q.Order("id desc")
	}
	lim := f.Limite
	if lim <= 0 || lim > MaxElenco {
		lim = MaxElenco
	}
	var out []model.Approval
	err := q.Limit(lim).Find(&out).Error
	return out, err
}

// Aperte conta le richieste in attesa (per il badge della console).
func (s *Store) Aperte() (int64, error) { return s.ApertePer(nil) }

// ApertePer è Aperte con le sole richieste dei workflow che acc vede.
func (s *Store) ApertePer(acc *accesso.Accesso) (int64, error) {
	var n int64
	err := s.perimetro(s.db.Model(&model.Approval{}), acc).Where("status = ?", model.ApprovalPending).Count(&n).Error
	return n, err
}
