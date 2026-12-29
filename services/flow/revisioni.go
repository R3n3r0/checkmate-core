package flow

import (
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"

	"gorm.io/gorm"
)

// salvaVersione aggiunge una versione con il workflow com'è ora e toglie le
// più vecchie oltre MaxVersioni. Un errore resta nel log: il workflow è già
// salvato.
func (s *Service) salvaVersione(id uint, attore string) {
	err := s.db.Transaction(func(tx *gorm.DB) error {
		var wf model.Workflow
		if err := tx.Preload("Nodes").Preload("Edges").First(&wf, id).Error; err != nil {
			return err
		}
		exp, err := esportato(&wf)
		if err != nil {
			return err
		}
		b, err := json.Marshal(exp)
		if err != nil {
			return err
		}
		var ultima int
		if err := tx.Model(&model.WorkflowRevision{}).Where("workflow_id = ?", id).
			Select("COALESCE(MAX(version), 0)").Scan(&ultima).Error; err != nil {
			return err
		}
		if len(attore) > 320 {
			attore = attore[:320]
		}
		v := model.WorkflowRevision{WorkflowID: id, Version: ultima + 1, Name: wf.Name,
			NodeCount: len(wf.Nodes), Actor: attore, Snapshot: string(b)}
		if err := tx.Create(&v).Error; err != nil {
			return err
		}
		return tx.Where("workflow_id = ? AND version <= ?", id, v.Version-MaxVersioni).
			Delete(&model.WorkflowRevision{}).Error
	})
	if err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("workflow %d: salvataggio della versione", id))
	}
}

func riassuntoVersione(v *model.WorkflowRevision) dto.WorkflowRevisionSummary {
	return dto.WorkflowRevisionSummary{Version: v.Version, CreatedAt: v.CreatedAt, Actor: v.Actor,
		Name: v.Name, NodeCount: v.NodeCount}
}

// Versioni elenca le versioni di un workflow, dalla più recente.
func (s *Service) Versioni(id uint) ([]dto.WorkflowRevisionSummary, error) {
	if _, err := s.load(id); err != nil {
		return nil, err
	}
	var righe []model.WorkflowRevision
	if err := s.db.Select("id", "workflow_id", "version", "name", "node_count", "actor", "created_at").
		Where("workflow_id = ?", id).Order("version DESC").Find(&righe).Error; err != nil {
		return nil, err
	}
	out := make([]dto.WorkflowRevisionSummary, 0, len(righe))
	for i := range righe {
		out = append(out, riassuntoVersione(&righe[i]))
	}
	return out, nil
}

// Versione ritorna una versione con il workflow com'era. gorm.ErrRecordNotFound
// se il workflow o la versione non c'è.
func (s *Service) Versione(id uint, versione int) (*dto.WorkflowRevisionResponse, error) {
	var v model.WorkflowRevision
	if err := s.db.Where("workflow_id = ? AND version = ?", id, versione).First(&v).Error; err != nil {
		return nil, err
	}
	out := dto.WorkflowRevisionResponse{WorkflowRevisionSummary: riassuntoVersione(&v)}
	if err := json.Unmarshal([]byte(v.Snapshot), &out.Workflow); err != nil {
		return nil, fmt.Errorf("versione %d del workflow %d illeggibile: %w", versione, id, err)
	}
	return &out, nil
}

// Ripristina riporta il workflow com'era in una versione, e salva il
// risultato come una versione nuova. Abilitazione e trigger restano come
// sono.
func (s *Service) Ripristina(id uint, versione int, attore string) (*dto.WorkflowResponse, error) {
	v, err := s.Versione(id, versione)
	if err != nil {
		return nil, err
	}
	w := v.Workflow
	return s.UpdateDa(id, &dto.WorkflowUpdateRequest{Name: w.Name, Params: w.Params, Nodes: w.Nodes, Edges: w.Edges}, attore)
}
