package controller

import (
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/approvals"
)

// toApprovalDTO converte una richiesta, con il permesso di d di deciderla.
func (a *ApprovalController) toApprovalDTO(r *model.Approval, d approvals.Decisore, nomi map[uint]string) dto.ApprovalDTO {
	out := dto.ApprovalDTO{
		ID: r.ID, WorkflowID: r.WorkflowID, WorkflowName: nomi[r.WorkflowID], RunID: r.RunID,
		OriginRunID: r.OriginRunID, NodeID: r.NodeID, Status: string(r.Status), Title: r.Title,
		Message: r.Message, Summary: r.Summary, ApproverRole: r.ApproverRole,
		Approvers: approvals.Approvatori(r), SignedLinks: r.SignedLinks, OnTimeout: r.OnTimeout,
		ExpiresAt: r.ExpiresAt, DecidedBy: r.DecidedBy, DecidedVia: r.DecidedVia,
		Comment: r.Comment, DecidedAt: r.DecidedAt, CreatedAt: r.CreatedAt,
		Kind: r.Kind, Iteration: r.Iterazione, Rule: r.Rule, RequestedBy: r.RequestedBy,
	}
	if err := a.servizio.PuoDecidere(r, d); err != nil {
		out.Reason = err.Error()
	} else {
		out.CanDecide = true
	}
	return out
}

// nomiWorkflow legge i nomi dei workflow delle richieste in una query.
func (a *ApprovalController) nomiWorkflow(rs []model.Approval) map[uint]string {
	ids := make([]uint, 0, len(rs))
	for _, r := range rs {
		ids = append(ids, r.WorkflowID)
	}
	out := map[uint]string{}
	if len(ids) == 0 {
		return out
	}
	var wfs []model.Workflow
	if err := a.db.Select("id", "name").Where("id IN ?", ids).Find(&wfs).Error; err == nil {
		for _, w := range wfs {
			out[w.ID] = w.Name
		}
	}
	return out
}
