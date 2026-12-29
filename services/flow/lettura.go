package flow

import (
	"encoding/json"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"
)

// List elenca i workflow salvati, dal più recente. Non carica la topologia:
// serve a popolare la lista "apri flow" della console.
func (s *Service) List() ([]dto.WorkflowSummary, error) { return s.ListPer(accesso.Pieno) }

// ListPer è List con i soli workflow che acc vede.
func (s *Service) ListPer(acc accesso.Accesso) ([]dto.WorkflowSummary, error) {
	var workflows []model.Workflow
	q := s.db.Preload("Nodes").Order("id desc")
	if !acc.Tutto {
		q = q.Where("team IN ?", acc.Visibili())
	}
	if err := q.Find(&workflows).Error; err != nil {
		return nil, err
	}
	summaries := make([]dto.WorkflowSummary, 0, len(workflows))
	for _, wf := range workflows {
		summaries = append(summaries, dto.WorkflowSummary{
			ID:        wf.ID,
			Name:      wf.Name,
			Enabled:   wf.Enabled,
			Team:      wf.Team,
			NodeCount: len(wf.Nodes),
			// Parametri illeggibili contano zero: la lista non deve fallire
			// per una riga.
			ParamCount: contaParametri(&wf),
			CreatedAt:  wf.CreatedAt,
			UpdatedAt:  wf.UpdatedAt,
		})
	}
	return summaries, nil
}

// Get carica un workflow con la sua topologia.
func (s *Service) Get(id uint) (*dto.WorkflowResponse, error) {
	wf, err := s.load(id)
	if err != nil {
		return nil, err
	}
	return toWorkflowResponse(wf), nil
}

func (s *Service) load(id uint) (*model.Workflow, error) {
	var wf model.Workflow
	if err := s.db.Preload("Nodes").Preload("Edges").First(&wf, id).Error; err != nil {
		return nil, err
	}
	return &wf, nil
}

func toWorkflowResponse(wf *model.Workflow) *dto.WorkflowResponse {
	// Liste sempre presenti, anche vuote: un workflow senza collegamenti
	// rispondeva "edges": null e la console non riusciva ad aprirlo.
	resp := &dto.WorkflowResponse{ID: wf.ID, Name: wf.Name, Enabled: wf.Enabled, Team: wf.Team,
		Params: []dto.WorkflowParam{}, Nodes: []dto.NodeResponse{}, Edges: []dto.EdgeResponse{}}
	if defs, err := parametriDi(wf); err == nil && defs != nil {
		resp.Params = defs
	}
	for _, n := range wf.Nodes {
		var cfg json.RawMessage
		if n.Config != "" {
			cfg = json.RawMessage(n.Config)
		}
		resp.Nodes = append(resp.Nodes, dto.NodeResponse{
			ID: n.ID, Name: n.Name, PluginID: n.PluginID, Config: cfg, PosX: n.PosX, PosY: n.PosY,
		})
	}
	for _, e := range wf.Edges {
		resp.Edges = append(resp.Edges, dto.EdgeResponse{
			ID: e.ID, FromNodeID: e.FromNodeID, FromPort: e.FromPort, ToNodeID: e.ToNodeID, ToPort: e.ToPort,
		})
	}
	return resp
}

func contaParametri(wf *model.Workflow) int {
	defs, _ := parametriDi(wf)
	return len(defs)
}
