package flow

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/relazioni"

	"gorm.io/gorm"
)

// Delete rimuove un workflow con la sua topologia, i trigger e lo storico run.
func (s *Service) Delete(id uint) error {
	if err := s.delete(id); err != nil {
		return err
	}
	if s.onDelete != nil {
		s.onDelete(id)
	}
	return nil
}

func (s *Service) delete(id uint) error {
	return s.db.Transaction(func(tx *gorm.DB) error {
		var wf model.Workflow
		if err := tx.First(&wf, id).Error; err != nil {
			return err
		}

		// I run vanno rimossi con i loro NodeRun: sono figli per RunID, non per
		// WorkflowID, quindi la cascata sul workflow non li raggiungerebbe.
		var runIDs []uint
		if err := tx.Model(&model.WorkflowRun{}).Where("workflow_id = ?", id).
			Pluck("id", &runIDs).Error; err != nil {
			return err
		}
		if len(runIDs) > 0 {
			if err := tx.Unscoped().Where("run_id IN ?", runIDs).Delete(&model.NodeRun{}).Error; err != nil {
				return err
			}
			if err := tx.Unscoped().Where("workflow_id = ?", id).Delete(&model.WorkflowRun{}).Error; err != nil {
				return err
			}
		}

		var triggerIDs []uint
		if err := tx.Unscoped().Model(&model.Trigger{}).Where("workflow_id = ?", id).Pluck("id", &triggerIDs).Error; err != nil {
			return err
		}
		if len(triggerIDs) > 0 {
			if err := tx.Where("trigger_id IN ?", triggerIDs).Delete(&model.TriggerAssetRun{}).Error; err != nil {
				return err
			}
			if err := tx.Where("trigger_id IN ?", triggerIDs).Delete(&model.TriggerLease{}).Error; err != nil {
				return err
			}
		}
		if err := tx.Unscoped().Where("workflow_id = ?", id).Delete(&model.Trigger{}).Error; err != nil {
			return err
		}
		if err := tx.Where("workflow_id = ?", id).Delete(&model.WorkflowRevision{}).Error; err != nil {
			return err
		}
		if err := tx.Unscoped().Where("workflow_id = ?", id).Delete(&model.PluginState{}).Error; err != nil {
			return err
		}
		// Le richieste di approvazione seguono i run: senza run nessuna
		// decisione ha più qualcosa da far proseguire. La tabella c'è sempre
		// dopo la migrazione; il controllo serve ai database parziali dei test.
		if tx.Migrator().HasTable(&model.Approval{}) {
			if err := tx.Where("workflow_id = ?", id).Delete(&model.Approval{}).Error; err != nil {
				return err
			}
		}
		// I finding seguono il workflow: senza, resterebbero aperti per
		// sempre, perché nessun run potrebbe più risolverli.
		if err := findings.DeleteWorkflow(tx, id); err != nil {
			return err
		}
		if err := relazioni.CancellaWorkflow(tx, id); err != nil {
			return err
		}
		if err := tx.Unscoped().Where("workflow_id = ?", id).Delete(&model.Edge{}).Error; err != nil {
			return err
		}
		if err := tx.Unscoped().Where("workflow_id = ?", id).Delete(&model.Node{}).Error; err != nil {
			return err
		}
		return tx.Unscoped().Delete(&model.Workflow{}, id).Error
	})
}
