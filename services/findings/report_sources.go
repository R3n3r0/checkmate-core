package findings

import (
	"go-va-continous-scanner/model"
)

// reportSources dice quali nodi (workflow e plugin) hanno prodotto i finding
// che rispettano f, con quanti ne ha prodotti ciascuno.
func (s *Store) reportSources(f Filter) ([]ReportSource, error) {
	var rows []struct {
		WorkflowID uint
		NodeID     uint
		N          int64
	}
	if err := s.filtered(f).Select("workflow_id, node_id, count(*) as n").Group("workflow_id, node_id").
		Order("workflow_id asc, node_id asc").Scan(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]ReportSource, 0, len(rows))
	if len(rows) == 0 {
		return out, nil
	}
	wfIDs := make([]uint, 0, len(rows))
	nodeIDs := make([]uint, 0, len(rows))
	for _, r := range rows {
		wfIDs = append(wfIDs, r.WorkflowID)
		if r.NodeID != 0 {
			nodeIDs = append(nodeIDs, r.NodeID)
		}
	}
	var wfs []model.Workflow
	if err := s.db.Select("id, name").Where("id IN ?", wfIDs).Find(&wfs).Error; err != nil {
		return nil, err
	}
	wfNames := make(map[uint]string, len(wfs))
	for _, w := range wfs {
		wfNames[w.ID] = w.Name
	}
	nodes := map[uint]model.Node{}
	if len(nodeIDs) > 0 {
		var ns []model.Node
		if err := s.db.Select("id, workflow_id, name, plugin_id").Where("id IN ?", nodeIDs).Find(&ns).Error; err != nil {
			return nil, err
		}
		for _, n := range ns {
			nodes[n.ID] = n
		}
	}
	for _, r := range rows {
		src := ReportSource{WorkflowID: r.WorkflowID, WorkflowName: wfNames[r.WorkflowID], NodeID: r.NodeID, Findings: r.N}
		if r.NodeID != 0 {
			if n, ok := nodes[r.NodeID]; ok && n.WorkflowID == r.WorkflowID {
				src.NodeName, src.PluginID = n.Name, n.PluginID
			} else {
				src.Missing = true
			}
		}
		out = append(out, src)
	}
	return out, nil
}
