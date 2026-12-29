package flow

import (
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// assetScelti ritorna gli host degli asset confermati che il selettore
// sceglie, al più MaxAssetsPerFire, e quanti ne restano fuori. Con un
// trigger vengono prima quelli che il trigger non ha mai scansionato, poi
// quelli scansionati da più tempo; a parità, i più critici.
//
// Un workflow di un team sceglie solo fra gli asset del team e quelli comuni.
func (s *Scheduler) assetScelti(sel *dto.TriggerAssets, triggerID *uint, workflowID uint) ([]string, int64, error) {
	q := s.db.Table("asset_meta AS a").Where("a.status = ?", model.AssetConfirmed)
	var wf model.Workflow
	if err := s.db.Select("id", "team").First(&wf, workflowID).Error; err != nil {
		return nil, 0, err
	}
	if wf.Team != "" {
		q = q.Where("a.team IN ?", []string{"", wf.Team})
	}
	if sel.Tag != "" {
		q = q.Where("a.tags LIKE ? ESCAPE '!'", findings.TagPattern(sel.Tag))
	}
	if r := model.CriticalityRankOf(sel.Criticality); r > 0 {
		q = q.Where("a.criticality_rank >= ?", r)
	}
	q = q.Session(&gorm.Session{})
	var tot int64
	if err := q.Count(&tot).Error; err != nil {
		return nil, 0, err
	}
	lim := s.MaxAssetsPerFire
	if lim <= 0 {
		lim = DefaultMaxAssets
	}
	if triggerID != nil {
		q = q.Joins("LEFT JOIN trigger_asset_runs r ON r.host = a.host AND r.trigger_id = ?", *triggerID).
			Order("r.started_at IS NOT NULL, r.started_at ASC")
	}
	var host []string
	if err := q.Order("a.criticality_rank DESC, a.host ASC").Limit(lim).Pluck("a.host", &host).Error; err != nil {
		return nil, 0, err
	}
	return host, max(tot-int64(len(host)), 0), nil
}

// segnaAsset ricorda che il trigger ha lanciato ora un run sull'host.
func (s *Scheduler) segnaAsset(triggerID uint, host string) {
	err := s.db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "trigger_id"}, {Name: "host"}},
		DoUpdates: clause.AssignmentColumns([]string{"started_at"}),
	}).Create(&model.TriggerAssetRun{TriggerID: triggerID, Host: host, StartedAt: time.Now().UTC()}).Error
	if err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("trigger %d: turno dell'asset %s", triggerID, host))
	}
}
