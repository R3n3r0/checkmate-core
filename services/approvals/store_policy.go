package approvals

import (
	"errors"
	"time"

	"go-va-continous-scanner/model"

	"gorm.io/gorm"
)

// ultimaPolicy ritorna la richiesta più recente aperta dalla policy per il
// nodo nel giro iterazione del run, nil se non ce n'è; le annullate non
// contano.
func (s *Store) ultimaPolicy(runID, nodeID uint, iterazione string) (*model.Approval, error) {
	var a model.Approval
	err := s.db.Where("kind = ? AND origin_run_id = ? AND node_id = ? AND iterazione = ? AND status <> ?",
		model.ApprovalKindPolicy, runID, nodeID, iterazione, model.ApprovalCancelled).Order("id desc").First(&a).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// annullaPolicyPrima annulla le richieste della policy ancora aperte per il
// nodo nel giro iterazione dei run indicati.
func (s *Store) annullaPolicyPrima(runs []uint, nodeID uint, iterazione, motivo string) error {
	if len(runs) == 0 {
		return nil
	}
	ora := s.now()
	return s.db.Model(&model.Approval{}).
		Where("kind = ? AND origin_run_id IN ? AND node_id = ? AND iterazione = ? AND status = ?",
			model.ApprovalKindPolicy, runs, nodeID, iterazione, model.ApprovalPending).
		Updates(map[string]any{
			"status": model.ApprovalCancelled, "decided_by": "sistema", "decided_via": "system",
			"comment": tronca(motivo, 1000), "decided_at": ora, "updated_at": ora,
		}).Error
}

// annullaPolicyRun annulla le richieste della policy ancora aperte del run.
func (s *Store) annullaPolicyRun(runID uint, motivo string) error {
	ora := s.now()
	return s.db.Model(&model.Approval{}).
		Where("kind = ? AND run_id = ? AND status = ?", model.ApprovalKindPolicy, runID, model.ApprovalPending).
		Updates(map[string]any{
			"status": model.ApprovalCancelled, "decided_by": "sistema", "decided_via": "system",
			"comment": tronca(motivo, 1000), "decided_at": ora, "updated_at": ora,
		}).Error
}

// policyDaRicordare ritorna le richieste della policy ancora pending la cui
// scadenza cade dentro (ora, limite] e per cui il promemoria non è ancora
// partito (flag NULL): sono quelle vicine alla scadenza da ricordare.
func (s *Store) policyDaRicordare(ora, limite time.Time, max int) ([]model.Approval, error) {
	var out []model.Approval
	err := s.db.Where("kind = ? AND status = ? AND promemoria_policy_inviato_at IS NULL AND expires_at > ? AND expires_at <= ?",
		model.ApprovalKindPolicy, model.ApprovalPending, ora, limite).
		Order("expires_at asc").Limit(max).Find(&out).Error
	return out, err
}

// segnaPromemoria marca il promemoria come inviato, una volta sola: l'UPDATE
// condizionato su promemoria_policy_inviato_at IS NULL fa vincere una sola
// istanza. Ritorna false se qualcun altro ha già segnato (o la riga non è più
// pending).
func (s *Store) segnaPromemoria(id uint, ora time.Time) (bool, error) {
	res := s.db.Model(&model.Approval{}).
		Where("id = ? AND status = ? AND promemoria_policy_inviato_at IS NULL", id, model.ApprovalPending).
		Updates(map[string]any{"promemoria_policy_inviato_at": ora, "updated_at": ora})
	return res.RowsAffected == 1, res.Error
}
