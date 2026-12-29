package flow

// Playbook: export, import e versioni dei workflow.
//
// Un workflow esportato (dto.WorkflowExport) è il playbook fuori dal
// database: nome, parametri, nodi con una chiave al posto dell'ID, edge.
// Non porta trigger, run, stato né finding, e nemmeno segreti: la config
// di un nodo nomina le variabili d'ambiente, non i loro valori. L'import
// lo crea come un workflow nuovo, con la stessa validazione della create.
//
// Ogni create, update e ripristino salva una versione (model.WorkflowRevision)
// con il workflow com'era, gli ID dei nodi compresi: un ripristino aggiorna
// sul posto i nodi che ci sono ancora, così finding e stato restano legati
// a loro. Si tengono le ultime MaxVersioni versioni per workflow.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

// MaxVersioni è quante versioni si tengono per workflow.
const MaxVersioni = 50

// ErrFormatoWorkflow: il file importato non è un workflow esportato.
var ErrFormatoWorkflow = fmt.Errorf("format deve essere %q: il file non è un workflow esportato da checkmate", dto.FormatoWorkflow)

// CreateDa è Create con chi la fa, per la versione.
func (s *Service) CreateDa(req *dto.WorkflowCreateRequest, attore string) (*dto.WorkflowResponse, error) {
	resp, err := s.Create(req)
	if err == nil {
		s.salvaVersione(resp.ID, attore)
	}
	return resp, err
}

// UpdateDa è Update con chi lo fa, per la versione.
// Un workflow di prima delle versioni non ne ha: la prima diventa com'era
// prima di questo update, così si può tornare indietro anche da lì.
func (s *Service) UpdateDa(id uint, req *dto.WorkflowUpdateRequest, attore string) (*dto.WorkflowResponse, error) {
	var n int64
	if err := s.db.Model(&model.WorkflowRevision{}).Where("workflow_id = ?", id).Count(&n).Error; err == nil && n == 0 {
		if _, err := s.load(id); err == nil {
			s.salvaVersione(id, "")
		}
	}
	resp, err := s.Update(id, req)
	if err == nil {
		s.salvaVersione(id, attore)
	}
	return resp, err
}

// esportato è il workflow nel formato di export, con gli ID dei nodi.
func esportato(wf *model.Workflow) (dto.WorkflowExport, error) {
	defs, err := parametriDi(wf)
	if err != nil {
		return dto.WorkflowExport{}, err
	}
	chiave := make(map[uint]string, len(wf.Nodes))
	out := dto.WorkflowExport{Format: dto.FormatoWorkflow, Name: wf.Name, Params: defs,
		Nodes: []dto.NodeCreateDTO{}, Edges: []dto.EdgeCreateDTO{}}
	for i, n := range wf.Nodes {
		k := fmt.Sprintf("n%d", i+1)
		chiave[n.ID] = k
		nd := dto.NodeCreateDTO{ID: n.ID, Key: k, Name: n.Name, PluginID: n.PluginID, PosX: n.PosX, PosY: n.PosY}
		if n.Config != "" {
			nd.Config = json.RawMessage(n.Config)
		}
		out.Nodes = append(out.Nodes, nd)
	}
	for _, e := range wf.Edges {
		out.Edges = append(out.Edges, dto.EdgeCreateDTO{FromKey: chiave[e.FromNodeID], FromPort: e.FromPort,
			ToKey: chiave[e.ToNodeID], ToPort: e.ToPort})
	}
	return out, nil
}

// Export ritorna il workflow come playbook, senza gli ID dei nodi: sono di
// questo database.
func (s *Service) Export(id uint) (*dto.WorkflowExport, error) {
	wf, err := s.load(id)
	if err != nil {
		return nil, err
	}
	out, err := esportato(wf)
	if err != nil {
		return nil, err
	}
	for i := range out.Nodes {
		out.Nodes[i].ID = 0
	}
	return &out, nil
}

// Import crea un workflow nuovo, comune, da un playbook esportato.
func (s *Service) Import(in *dto.WorkflowExport, attore string) (*dto.WorkflowResponse, error) {
	return s.ImportIn(in, attore, nil)
}

// ImportIn è Import nel team dato (nil o "" = comune). Il playbook non porta
// il team: si sceglie a ogni import.
func (s *Service) ImportIn(in *dto.WorkflowExport, attore string, team *string) (*dto.WorkflowResponse, error) {
	if in.Format != dto.FormatoWorkflow {
		return nil, ErrFormatoWorkflow
	}
	if strings.TrimSpace(in.Name) == "" {
		return nil, errors.New("name: il workflow deve avere un nome")
	}
	if len(in.Nodes) == 0 {
		return nil, errors.New("nodes: il workflow non ha nodi")
	}
	nodi := make([]dto.NodeCreateDTO, len(in.Nodes))
	for i, n := range in.Nodes {
		if n.Key == "" || n.Name == "" || n.PluginID == "" {
			return nil, fmt.Errorf("nodes[%d]: key, name e plugin_id sono obbligatori", i)
		}
		n.ID = 0
		nodi[i] = n
	}
	for i, e := range in.Edges {
		if e.FromKey == "" || e.FromPort == "" || e.ToKey == "" || e.ToPort == "" {
			return nil, fmt.Errorf("edges[%d]: from_key, from_port, to_key e to_port sono obbligatori", i)
		}
	}
	return s.CreateDa(&dto.WorkflowCreateRequest{Name: in.Name, Team: team, Params: in.Params, Nodes: nodi, Edges: in.Edges}, attore)
}
