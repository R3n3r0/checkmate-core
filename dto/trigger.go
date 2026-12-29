package dto

import (
	"time"

	"go-va-continous-scanner/model"
)

// TriggerCreateRequest crea un trigger cron su un workflow.
type TriggerCreateRequest struct {
	// CronExpr è un'espressione robfig/cron, es. "@every 1m" o "*/5 * * * *".
	CronExpr string `json:"cron_expr" binding:"required"`
	// Params sono i valori dei parametri del workflow per i run di questo
	// trigger.
	Params map[string]any `json:"params,omitempty"`
	// Assets, se c'è, fa lanciare al trigger un run per ogni asset
	// confermato che corrisponde al selettore, con l'host nel parametro
	// Assets.Param.
	Assets *TriggerAssets `json:"assets,omitempty"`
}

// TriggerAssets sceglie gli asset su cui gira un trigger.
type TriggerAssets struct {
	// Param è il parametro del workflow che riceve l'host dell'asset.
	Param string `json:"param"`
	// Tag esatto; vuoto = qualunque.
	Tag string `json:"tag,omitempty"`
	// Criticality minima (low, medium, high, critical); vuota = qualunque.
	Criticality string `json:"criticality,omitempty"`
}

// TriggerResponse rappresenta un trigger persistito.
type TriggerResponse struct {
	ID         uint              `json:"id"`
	WorkflowID uint              `json:"workflow_id"`
	Type       model.TriggerType `json:"type"`
	CronExpr   string            `json:"cron_expr"`
	Enabled    bool              `json:"enabled"`
	Params     map[string]any    `json:"params,omitempty"`
	Assets     *TriggerAssets    `json:"assets,omitempty"`
	// CreatedBy è chi ha creato il trigger (identita.Codifica); assente per
	// i trigger creati prima che lo si salvasse.
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// ToTriggerResponse mappa il model nel DTO. Parametri illeggibili (una riga
// scritta a mano) non impediscono di vedere il trigger: restano fuori.
func ToTriggerResponse(t *model.Trigger) TriggerResponse {
	r := TriggerResponse{
		ID:         t.ID,
		WorkflowID: t.WorkflowID,
		Type:       t.Type,
		CronExpr:   t.CronExpr,
		Enabled:    t.Enabled,
		Params:     t.Valori(),
		CreatedBy:  t.CreatedBy,
		CreatedAt:  t.CreatedAt,
	}
	if t.AssetParam != "" {
		r.Assets = &TriggerAssets{Param: t.AssetParam, Tag: t.AssetTag, Criticality: t.AssetCriticality}
	}
	return r
}

// AssetRunRequest è il body di POST /api/workflows/:id/run-assets: un run
// per ogni asset confermato che Assets sceglie, con l'host nel parametro
// Assets.Param e gli altri valori da Params.
type AssetRunRequest struct {
	Params map[string]any `json:"params,omitempty"`
	Assets *TriggerAssets `json:"assets"`
}

// AssetRunResponse dice su quali host sono partiti i run (in background) e
// quanti asset sono rimasti fuori per il limite.
type AssetRunResponse struct {
	Hosts   []string `json:"hosts"`
	Skipped int64    `json:"skipped"`
}
