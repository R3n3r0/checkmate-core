package findings

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"

	"gorm.io/gorm"
)

// limitaWorkflow tiene in q le sole righe la cui colonna col è un workflow
// che acc vede. Nil o un accesso pieno non limitano.
func (s *Store) limitaWorkflow(q *gorm.DB, acc *accesso.Accesso, col string) *gorm.DB {
	if acc == nil || acc.Tutto {
		return q
	}
	return q.Where(col+" IN (?)", s.db.Model(&model.Workflow{}).Select("id").Where("team IN ?", acc.Visibili()))
}

// limitaWorkflowGestiti è limitaWorkflow per le scritture: tiene le sole
// righe di un workflow che acc gestisce, mai i comuni (team ""). Nil o un
// accesso pieno non limitano; senza team non resta nulla. Le letture usano
// limitaWorkflow, che comprende i comuni.
func (s *Store) limitaWorkflowGestiti(q *gorm.DB, acc *accesso.Accesso, col string) *gorm.DB {
	if acc == nil || acc.Tutto {
		return q
	}
	gestiti := acc.Gestiti()
	if len(gestiti) == 0 {
		return q.Where("1 = 0")
	}
	return q.Where(col+" IN (?)", s.db.Model(&model.Workflow{}).Select("id").Where("team IN ?", gestiti))
}
