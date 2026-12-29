package findings

import (
	"fmt"
	"slices"
	"time"

	"go-va-continous-scanner/model"

	"gorm.io/gorm"
)

func (s *Store) filtered(f Filter) *gorm.DB {
	return s.filtratoCon(f, s.politicaPer(f), s.now())
}

// politicaPer è la politica SLA che serve a filtrare con f: solo il filtro
// overdue la usa.
func (s *Store) politicaPer(f Filter) SLA {
	if f.Overdue {
		return s.PoliticaSLA()
	}
	return SLA{}
}

// filtratoCon è filtered con politica SLA e istante già scelti: chi poi
// calcola due_at, overdue e il triage effettivo sulle righe deve usare gli
// stessi.
func (s *Store) filtratoCon(f Filter, p SLA, ora time.Time) *gorm.DB {
	q := s.limitaWorkflow(s.db.Model(&model.Finding{}), f.Accesso, "workflow_id")
	if f.Overdue {
		q = inRitardo(q, p, ora)
	}
	switch {
	case f.Status == model.FindingOpen && f.RisoltiDal != nil:
		q = q.Where("(status = ? OR (status = ? AND resolved_at >= ?))", model.FindingOpen, model.FindingResolved, f.RisoltiDal.UTC())
	case f.Status != "":
		q = q.Where("status = ?", f.Status)
	}
	if len(f.WorkflowIDs) > 0 {
		q = q.Where("workflow_id IN ?", f.WorkflowIDs)
	}
	if len(f.Hosts) > 0 {
		q = q.Where("host IN ?", f.Hosts)
	}
	if f.RunID != 0 {
		if len(f.Fingerprints) == 0 {
			q = q.Where("1 = 0")
		} else {
			q = q.Where("fingerprint IN ?", f.Fingerprints)
		}
	}
	if f.MinSeverity != "" {
		q = q.Where("severity_rank >= ?", f.MinSeverity.Rank())
	}
	if f.Asset != "" {
		q = q.Where("asset = ?", f.Asset)
	}
	switch f.Host {
	case "":
	case NoHost:
		q = q.Where("host = ?", "")
	default:
		q = q.Where("host = ?", f.Host)
	}
	if f.Kind != "" {
		q = q.Where("kind = ?", f.Kind)
	}
	if f.WorkflowID != 0 {
		q = q.Where("workflow_id = ?", f.WorkflowID)
	}
	if f.Search != "" {
		// LOWER su entrambi i lati: LIKE è case-insensitive su SQLite e MySQL
		// ma non su Postgres.
		p := likeEscape(f.Search)
		q = q.Where("(LOWER(title) LIKE ? ESCAPE '!' OR LOWER(asset) LIKE ? ESCAPE '!' OR LOWER(finding_key) LIKE ? ESCAPE '!')", p, p, p)
	}
	return triageFiltered(s.assetFiltered(q, f), f, ora)
}

// MaxImpronteRun è quante impronte di un run entrano nel filtro run_id: i
// database hanno un tetto ai parametri di una query.
const MaxImpronteRun = 10000

// ImpronteRun dà il workflow di un run e le impronte dei finding che ha
// trovato. La imposta il servizio dei workflow (SetImpronteRun).
type ImpronteRun func(runID uint) (workflowID uint, impronte []string, err error)

// SetImpronteRun imposta come si leggono i finding di un run.
func (s *Store) SetImpronteRun(fn ImpronteRun) { s.impronteRun = fn }

// RisolviRun traduce f.RunID nel workflow e nelle impronte del run. Senza
// RunID non fa niente. Un run che non c'è o senza più output dà un errore
// ErrInvalidFilter; gli altri errori sono del database.
func (s *Store) RisolviRun(f *Filter) error {
	if f.RunID == 0 {
		return nil
	}
	if s.impronteRun == nil {
		return fmt.Errorf("%w: run_id non è disponibile", ErrInvalidFilter)
	}
	// Un run fuori dal perimetro risponde come uno che non c'è: nemmeno
	// il messaggio dice se esiste o se il suo output è stato potato.
	if f.Accesso != nil && !f.Accesso.Tutto {
		var n int64
		err := s.db.Table("workflow_runs").Joins("JOIN workflows ON workflows.id = workflow_runs.workflow_id").
			Where("workflow_runs.id = ? AND workflow_runs.deleted_at IS NULL AND workflows.deleted_at IS NULL AND workflows.team IN ?", f.RunID, f.Accesso.Visibili()).Count(&n).Error
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%w: run_id: il run %d non esiste", ErrInvalidFilter, f.RunID)
		}
	}
	wf, fps, err := s.impronteRun(f.RunID)
	if err != nil {
		return err
	}
	if len(fps) > MaxImpronteRun {
		fps = fps[:MaxImpronteRun]
	}
	// Il run restringe: con altri workflow già scelti, si tiene il suo solo
	// se è fra quelli, altrimenti niente.
	if len(f.WorkflowIDs) > 0 && !slices.Contains(f.WorkflowIDs, wf) {
		fps = nil
	}
	f.WorkflowIDs = []uint{wf}
	f.Fingerprints = fps
	return nil
}
