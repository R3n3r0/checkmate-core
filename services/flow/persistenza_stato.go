package flow

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"

	"gorm.io/gorm"
)

// leggiStato ritorna lo stato salvato del nodo, nil se non c'è o se l'ha
// scritto un altro plugin.
func (s *Service) leggiStato(wfID uint, ambito string, n model.Node) (json.RawMessage, error) {
	var rows []model.PluginState
	if err := s.db.Where("workflow_id = ? AND node_id = ? AND scope = ?", wfID, n.ID, ambito).Limit(1).Find(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 || rows[0].PluginID != n.PluginID || rows[0].State == "" {
		return nil, nil
	}
	return json.RawMessage(rows[0].State), nil
}

// scriviStato valida e salva lo stato restituito dal nodo. Il letterale null
// lo cancella.
func (s *Service) scriviStato(wfID, runID uint, ambito string, n model.Node, st json.RawMessage) error {
	if len(st) > plugincontract.MaxStateBytes {
		return fmt.Errorf("stato di %d byte oltre il limite di %d: non salvato", len(st), plugincontract.MaxStateBytes)
	}
	t := bytes.TrimSpace(st)
	if !json.Valid(t) {
		return fmt.Errorf("lo stato restituito dal plugin non è JSON valido: non salvato")
	}
	if string(t) == "null" {
		if err := s.db.Unscoped().Where("workflow_id = ? AND node_id = ? AND scope = ?", wfID, n.ID, ambito).Delete(&model.PluginState{}).Error; err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("run %d: cancellazione dello stato del nodo %d", runID, n.ID))
			return fmt.Errorf("cancellazione dello stato del nodo fallita")
		}
		return nil
	}
	riga := model.PluginState{WorkflowID: wfID, NodeID: n.ID, Scope: ambito, PluginID: n.PluginID, State: string(t), Size: len(t), RunID: runID}
	aggiorna := func(tx *gorm.DB) (bool, error) {
		res := tx.Model(&model.PluginState{}).Where("workflow_id = ? AND node_id = ? AND scope = ?", wfID, n.ID, ambito).
			Updates(map[string]any{"plugin_id": riga.PluginID, "state": riga.State, "size": riga.Size, "run_id": runID})
		return res.RowsAffected > 0, res.Error
	}
	err := s.db.Transaction(func(tx *gorm.DB) error {
		fatto, err := aggiorna(tx)
		if err != nil || fatto {
			return err
		}
		return tx.Create(&riga).Error
	})
	if err != nil {
		// Due run dello stesso workflow insieme: il secondo si ferma sul
		// vincolo di unicità della riga creata dal primo, e la aggiorna.
		if fatto, err2 := aggiorna(s.db); err2 == nil && fatto {
			return nil
		}
		logger.LogErrorWithLine(err, fmt.Sprintf("run %d: salvataggio dello stato del nodo %d", runID, n.ID))
		return fmt.Errorf("salvataggio dello stato del nodo fallito")
	}
	return nil
}

// StatiNodi elenca gli stati salvati dei nodi di un workflow, per nodo.
// gorm.ErrRecordNotFound se il workflow non esiste.
func (s *Service) StatiNodi(wfID uint) ([]dto.NodeStateDTO, error) {
	var wf model.Workflow
	if err := s.db.Select("id").First(&wf, wfID).Error; err != nil {
		return nil, err
	}
	var rows []model.PluginState
	if err := s.db.Where("workflow_id = ?", wfID).Order("node_id, scope").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]dto.NodeStateDTO, 0, len(rows))
	for _, r := range rows {
		out = append(out, dto.NodeStateDTO{NodeID: r.NodeID, Scope: r.Scope, PluginID: r.PluginID, Size: r.Size, RunID: r.RunID, UpdatedAt: r.UpdatedAt})
	}
	return out, nil
}

// AzzeraStato cancella lo stato di un nodo, in tutti i suoi ambiti: alla
// prossima esecuzione il plugin riparte come la prima volta. gorm.ErrRecordNotFound se il workflow
// non esiste, ErrStatoNonTrovato se il nodo non ha stato.
func (s *Service) AzzeraStato(wfID, nodeID uint) error {
	var wf model.Workflow
	if err := s.db.Select("id").First(&wf, wfID).Error; err != nil {
		return err
	}
	res := s.db.Unscoped().Where("workflow_id = ? AND node_id = ?", wfID, nodeID).Delete(&model.PluginState{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrStatoNonTrovato
	}
	return nil
}
