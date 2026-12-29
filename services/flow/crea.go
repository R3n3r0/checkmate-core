package flow

import (
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"

	"gorm.io/gorm"
)

// Create materializza un workflow con i suoi nodi ed edge. Gli edge del DTO
// referenziano i nodi per chiave lato client; qui le chiavi vengono risolte
// negli ID assegnati dal database.
func (s *Service) Create(req *dto.WorkflowCreateRequest) (*dto.WorkflowResponse, error) {
	// Valida i plugin referenziati e la compatibilità di tipo degli edge: un
	// collegamento è ammesso solo se il tipo della porta di uscita combacia con
	// quello della porta di ingresso. Meglio fallire alla creazione che scoprire
	// un flow incoerente solo al run.
	if err := s.validateGraph(req); err != nil {
		return nil, err
	}
	params, err := codificaParametri(req.Params)
	if err != nil {
		return nil, err
	}

	var created model.Workflow
	err = s.db.Transaction(func(tx *gorm.DB) error {
		wf := model.Workflow{Name: req.Name, Enabled: true, Params: params, ScopeRev: revisioneAmbito(req.Params)}
		if req.Team != nil {
			wf.Team = *req.Team
		}
		if err := tx.Create(&wf).Error; err != nil {
			return err
		}
		if err := insertGraph(tx, wf.ID, req.Nodes, req.Edges); err != nil {
			return err
		}
		created = wf
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.Get(created.ID)
}

// insertGraph materializza nodi ed edge di un workflow nuovo. Gli edge
// referenziano i nodi per chiave lato client: qui le chiavi vengono risolte
// negli ID assegnati dal database. L'update passa da syncGraph.
func insertGraph(tx *gorm.DB, workflowID uint, nodes []dto.NodeCreateDTO, edges []dto.EdgeCreateDTO) error {
	keyToID := make(map[string]uint, len(nodes))
	for _, nd := range nodes {
		if _, dup := keyToID[nd.Key]; dup {
			return fmt.Errorf("chiave nodo duplicata: %q", nd.Key)
		}
		node := newNode(workflowID, nd)
		if err := tx.Create(&node).Error; err != nil {
			return err
		}
		keyToID[nd.Key] = node.ID
	}
	return insertEdges(tx, workflowID, keyToID, edges)
}

func newNode(workflowID uint, nd dto.NodeCreateDTO) model.Node {
	return model.Node{
		WorkflowID: workflowID,
		Name:       nd.Name,
		PluginID:   nd.PluginID,
		Config:     string(nd.Config),
		PosX:       nd.PosX,
		PosY:       nd.PosY,
	}
}

// insertEdges crea gli edge, risolvendo le chiavi dei nodi negli ID.
func insertEdges(tx *gorm.DB, workflowID uint, keyToID map[string]uint, edges []dto.EdgeCreateDTO) error {
	for _, ed := range edges {
		from, ok := keyToID[ed.FromKey]
		if !ok {
			return fmt.Errorf("edge: from_key %q non corrisponde ad alcun nodo", ed.FromKey)
		}
		to, ok := keyToID[ed.ToKey]
		if !ok {
			return fmt.Errorf("edge: to_key %q non corrisponde ad alcun nodo", ed.ToKey)
		}
		edge := model.Edge{
			WorkflowID: workflowID,
			FromNodeID: from,
			FromPort:   ed.FromPort,
			ToNodeID:   to,
			ToPort:     ed.ToPort,
		}
		if err := tx.Create(&edge).Error; err != nil {
			return err
		}
	}
	return nil
}
