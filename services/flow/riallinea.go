package flow

import (
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"sort"

	"gorm.io/gorm"
)

// RiallineaTuttiGliAmbiti riallinea i workflow il cui ScopeRev non è quello
// della regola di oggi (all'avvio, dopo un aggiornamento). Ritorna quanti
// run hanno cambiato ambito.
func (s *Service) RiallineaTuttiGliAmbiti() (int, error) {
	var wfs []model.Workflow
	if err := s.db.Select("id", "params", "scope_rev").Find(&wfs).Error; err != nil {
		return 0, err
	}
	tot := 0
	for i := range wfs {
		defs, err := parametriDi(&wfs[i])
		if err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("workflow %d: riallineamento degli ambiti", wfs[i].ID))
			continue
		}
		if wfs[i].ScopeRev == revisioneAmbito(defs) {
			continue
		}
		n, err := s.RiallineaAmbiti(wfs[i].ID)
		tot += n
		if err != nil {
			// Un workflow che non si riallinea non ferma gli altri; riprova
			// al prossimo avvio.
			logger.LogErrorWithLine(err, fmt.Sprintf("workflow %d: riallineamento degli ambiti", wfs[i].ID))
		}
	}
	return tot, nil
}

// riallineaSeServe riallinea il workflow solo se la regola dei suoi ambiti
// è cambiata (ScopeRev): salvare un workflow senza toccare i parametri
// Target non rilegge tutti i suoi run.
func (s *Service) riallineaSeServe(workflowID uint) (int, error) {
	var wf model.Workflow
	if err := s.db.Select("id", "params", "scope_rev").First(&wf, workflowID).Error; err != nil {
		return 0, err
	}
	defs, err := parametriDi(&wf)
	if err != nil {
		return 0, err
	}
	if wf.ScopeRev == revisioneAmbito(defs) {
		return 0, nil
	}
	return s.RiallineaAmbiti(workflowID)
}

// RiallineaAmbiti ricalcola l'ambito dei run del workflow con i parametri di
// oggi e sposta finding, stato dei nodi e relazioni di ogni ambito vecchio
// in quello nuovo. Dove il nuovo ambito ha già stato o relazioni di un nodo,
// tiene quelle e scarta le vecchie: sono una fotografia, il prossimo run le
// riscrive. Ritorna quanti run hanno cambiato ambito.
func (s *Service) RiallineaAmbiti(workflowID uint) (int, error) {
	var wf model.Workflow
	if err := s.db.Select("id", "params").First(&wf, workflowID).Error; err != nil {
		return 0, err
	}
	defs, err := parametriDi(&wf)
	if err != nil {
		return 0, err
	}
	type riga struct {
		ID     uint
		Scope  string
		Params string
	}
	// Ambito vecchio → nuovo, e i run da aggiornare per ogni nuovo.
	verso := map[string]string{}
	runPer := map[string][]uint{}
	// A pagine sull'ID, a mano: FindInBatches con una struct diversa dal
	// modello cerca la chiave primaria nel posto sbagliato e va in panic.
	var ultimo uint
	for {
		var righe []riga
		if err := s.db.Model(&model.WorkflowRun{}).Select("id", "scope", "params").
			Where("workflow_id = ? AND id > ?", workflowID, ultimo).Order("id").Limit(500).Scan(&righe).Error; err != nil {
			return 0, err
		}
		if len(righe) == 0 {
			break
		}
		for _, r := range righe {
			ultimo = r.ID
			var valori map[string]any
			if r.Params != "" {
				if err := json.Unmarshal([]byte(r.Params), &valori); err != nil {
					// Un run illeggibile resta nel suo ambito: non ferma gli altri.
					continue
				}
			}
			nuovo := Ambito(defs, valori)
			if nuovo == r.Scope {
				continue
			}
			verso[r.Scope] = nuovo
			runPer[nuovo] = append(runPer[nuovo], r.ID)
		}
	}
	cambiati := 0
	err = s.db.Transaction(func(tx *gorm.DB) error {
		for nuovo, ids := range runPer {
			for i := 0; i < len(ids); i += 500 {
				fine := min(i+500, len(ids))
				if err := tx.Model(&model.WorkflowRun{}).Where("id IN ?", ids[i:fine]).UpdateColumn("scope", nuovo).Error; err != nil {
					return err
				}
			}
			cambiati += len(ids)
		}
		vecchi := make([]string, 0, len(verso))
		for v := range verso {
			vecchi = append(vecchi, v)
		}
		sort.Strings(vecchi)
		for _, vecchio := range vecchi {
			nuovo := verso[vecchio]
			if err := tx.Model(&model.Finding{}).Where("workflow_id = ? AND scope = ?", workflowID, vecchio).
				UpdateColumn("scope", nuovo).Error; err != nil {
				return err
			}
			for _, tab := range []any{&model.PluginState{}, &model.Relation{}} {
				// Prima i nodi, poi la DELETE: MySQL non accetta una
				// sottoquery sulla tabella da cui cancella.
				var gia []uint
				if err := tx.Model(tab).Where("workflow_id = ? AND scope = ?", workflowID, nuovo).
					Distinct("node_id").Pluck("node_id", &gia).Error; err != nil {
					return err
				}
				if len(gia) > 0 {
					if err := tx.Where("workflow_id = ? AND scope = ? AND node_id IN ?", workflowID, vecchio, gia).
						Delete(tab).Error; err != nil {
						return err
					}
				}
				if err := tx.Model(tab).Where("workflow_id = ? AND scope = ?", workflowID, vecchio).
					UpdateColumn("scope", nuovo).Error; err != nil {
					return err
				}
			}
		}
		return tx.Model(&model.Workflow{}).Where("id = ?", workflowID).UpdateColumn("scope_rev", revisioneAmbito(defs)).Error
	})
	if err != nil {
		return 0, err
	}
	return cambiati, nil
}
