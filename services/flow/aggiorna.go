package flow

import (
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/relazioni"
	"sort"

	"gorm.io/gorm"
)

// Update sostituisce nome e topologia di un workflow esistente, dentro una
// transazione. I nodi che il client rimanda con il loro ID (e con lo stesso
// plugin) vengono aggiornati sul posto e conservano l'ID: i NodeRun
// archiviati e i finding restano legati a loro. Gli altri nodi vengono
// creati, quelli che non compaiono più cancellati; gli edge sono ricreati.
// La risposta elenca i nodi nell'ordine della richiesta.
func (s *Service) Update(id uint, req *dto.WorkflowUpdateRequest) (*dto.WorkflowResponse, error) {
	// Riusa la validazione della create: stessa forma di grafo, stesse regole.
	graph := &dto.WorkflowCreateRequest{Name: req.Name, Params: req.Params, Nodes: req.Nodes, Edges: req.Edges}
	if err := s.validateGraph(graph); err != nil {
		return nil, err
	}
	params, err := codificaParametri(req.Params)
	if err != nil {
		return nil, err
	}

	var order []uint
	err = s.db.Transaction(func(tx *gorm.DB) error {
		var wf model.Workflow
		if err := tx.First(&wf, id).Error; err != nil {
			return err
		}

		wf.Name = req.Name
		wf.Params = params
		if req.Team != nil {
			wf.Team = *req.Team
		}
		if req.Enabled != nil {
			wf.Enabled = *req.Enabled
		}
		if err := tx.Save(&wf).Error; err != nil {
			return err
		}

		var err error
		order, err = syncGraph(tx, wf.ID, req.Nodes, req.Edges)
		return err
	})
	if err != nil {
		return nil, err
	}
	// I parametri Target possono essere cambiati: gli ambiti dei run salvati
	// seguono la regola nuova. Un errore qui non annulla il salvataggio, il
	// prossimo avvio riprova (ScopeRev resta quello vecchio).
	if _, err := s.riallineaSeServe(id); err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("workflow %d: riallineamento degli ambiti fallito", id))
	}
	resp, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	sortNodes(resp, order)
	return resp, nil
}

// syncGraph allinea la topologia salvata a quella della richiesta e ritorna
// gli ID dei nodi nell'ordine della richiesta.
//
// Un nodo conserva l'ID se la richiesta porta l'ID di un nodo del workflow
// con lo stesso plugin. Cambiare plugin a un nodo ne fa un nodo nuovo: run e
// finding del vecchio parlano di un altro plugin. Un ID sconosciuto (di un
// nodo già cancellato o di un altro workflow) o ripetuto non è un errore:
// quel nodo viene creato, come se l'ID non ci fosse.
func syncGraph(tx *gorm.DB, workflowID uint, nodes []dto.NodeCreateDTO, edges []dto.EdgeCreateDTO) ([]uint, error) {
	var existing []model.Node
	if err := tx.Where("workflow_id = ?", workflowID).Find(&existing).Error; err != nil {
		return nil, err
	}
	byID := make(map[uint]model.Node, len(existing))
	for _, n := range existing {
		byID[n.ID] = n
	}

	keyToID := make(map[string]uint, len(nodes))
	kept := make(map[uint]bool, len(nodes))
	order := make([]uint, 0, len(nodes))
	for _, nd := range nodes {
		if _, dup := keyToID[nd.Key]; dup {
			return nil, fmt.Errorf("chiave nodo duplicata: %q", nd.Key)
		}
		if old, ok := byID[nd.ID]; ok && nd.ID != 0 && !kept[nd.ID] && old.PluginID == nd.PluginID {
			// Mappa e non struct: con Updates(struct) gorm salterebbe i
			// valori zero (posizione 0, config vuota).
			if err := tx.Model(&model.Node{}).Where("id = ?", old.ID).Updates(map[string]any{
				"name": nd.Name, "config": string(nd.Config), "pos_x": nd.PosX, "pos_y": nd.PosY,
			}).Error; err != nil {
				return nil, err
			}
			kept[old.ID] = true
			keyToID[nd.Key] = old.ID
			order = append(order, old.ID)
			continue
		}
		node := newNode(workflowID, nd)
		if err := tx.Create(&node).Error; err != nil {
			return nil, err
		}
		keyToID[nd.Key] = node.ID
		order = append(order, node.ID)
	}

	// Via gli edge e i nodi che non ci sono più. Unscoped perché il
	// soft-delete di gorm lascerebbe le vecchie righe a sporcare le query
	// successive sullo stesso workflow.
	if err := tx.Unscoped().Where("workflow_id = ?", workflowID).Delete(&model.Edge{}).Error; err != nil {
		return nil, err
	}
	removed := make([]uint, 0, len(existing))
	for _, n := range existing {
		if !kept[n.ID] {
			removed = append(removed, n.ID)
		}
	}
	if len(removed) > 0 {
		if err := tx.Unscoped().Where("workflow_id = ? AND id IN ?", workflowID, removed).Delete(&model.Node{}).Error; err != nil {
			return nil, err
		}
		// Lo stato persistente e le relazioni materializzate seguono il nodo.
		if err := tx.Unscoped().Where("workflow_id = ? AND node_id IN ?", workflowID, removed).Delete(&model.PluginState{}).Error; err != nil {
			return nil, err
		}
		if err := relazioni.CancellaNodi(tx, workflowID, removed); err != nil {
			return nil, err
		}
	}

	if err := insertEdges(tx, workflowID, keyToID, edges); err != nil {
		return nil, err
	}
	return order, nil
}

// sortNodes riordina i nodi della risposta secondo order (gli ID nell'ordine
// della richiesta): il client ritrova i suoi nodi per posizione anche quando
// alcuni hanno conservato l'ID e altri ne hanno uno nuovo.
func sortNodes(resp *dto.WorkflowResponse, order []uint) {
	pos := make(map[uint]int, len(order))
	for i, id := range order {
		pos[id] = i
	}
	sort.SliceStable(resp.Nodes, func(a, b int) bool {
		pa, oka := pos[resp.Nodes[a].ID]
		pb, okb := pos[resp.Nodes[b].ID]
		if oka != okb {
			return oka
		}
		return pa < pb
	})
}

// SetEnabled cambia solo il flag enabled di un workflow: nodi, edge e
// trigger restano come sono. Lo scheduler rilegge il flag a ogni tick (vedi
// fire), quindi non c'è nulla da ripianificare. Se il workflow non esiste
// l'errore è gorm.ErrRecordNotFound.
func (s *Service) SetEnabled(id uint, enabled bool) (*dto.WorkflowResponse, error) {
	err := s.db.Transaction(func(tx *gorm.DB) error {
		var wf model.Workflow
		if err := tx.Select("id").First(&wf, id).Error; err != nil {
			return err
		}
		return tx.Model(&model.Workflow{}).Where("id = ?", id).Update("enabled", enabled).Error
	})
	if err != nil {
		return nil, err
	}
	return s.Get(id)
}
