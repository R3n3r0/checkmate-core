package approvals

import (
	"errors"
	"time"

	"go-va-continous-scanner/model"

	"gorm.io/gorm"
)

// Store è la persistenza delle richieste di approvazione.
type Store struct {
	db  *gorm.DB
	now func() time.Time
}

// NewStore crea lo store.
func NewStore(db *gorm.DB) *Store {
	return &Store{db: db, now: func() time.Time { return time.Now().UTC() }}
}

// ErrNonTrovata: la richiesta non esiste.
var ErrNonTrovata = errors.New("richiesta di approvazione non trovata")

// ultima ritorna la richiesta più recente del nodo lungo la catena dei run
// (il run e quelli che riprende), nil se non ce n'è. Una richiesta annullata
// non conta: il nodo ne apre una nuova. Le richieste aperte dalla policy
// sullo stesso nodo (Kind policy) non sono del gate.
func (s *Store) ultima(catena []uint, nodeID uint) (*model.Approval, error) {
	if len(catena) == 0 {
		return nil, nil
	}
	var a model.Approval
	err := s.db.Where("node_id = ? AND (run_id IN ? OR origin_run_id IN ?) AND status <> ? AND kind = ?",
		nodeID, catena, catena, model.ApprovalCancelled, "").Order("id desc").First(&a).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// giriInAttesa dice se il run ha richieste ancora aperte per un giro di un
// ciclo il cui nodo è WAITING: il run non prosegue finché non sono decise
// tutte (alla prosecuzione un ciclo riparte da capo, e ogni decisione
// presa da sola lo rifarebbe intero).
func (s *Store) giriInAttesa(runID uint) (bool, error) {
	var aperte []model.Approval
	if err := s.db.Select("node_id", "iterazione").
		Where("run_id = ? AND status = ? AND iterazione <> ?", runID, model.ApprovalPending, "").
		Find(&aperte).Error; err != nil || len(aperte) == 0 {
		return false, err
	}
	for _, a := range aperte {
		var n int64
		if err := s.db.Model(&model.NodeRun{}).
			Where("run_id = ? AND node_id = ? AND iterazione = ? AND status = ?", runID, a.NodeID, a.Iterazione, model.RunWaiting).
			Count(&n).Error; err != nil {
			return false, err
		}
		if n > 0 {
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) crea(a *model.Approval) error { return s.db.Create(a).Error }

// sposta lega la richiesta al run che ora la aspetta (una ripresa).
func (s *Store) sposta(id, runID uint) error {
	return s.db.Model(&model.Approval{}).Where("id = ?", id).
		Updates(map[string]any{"run_id": runID, "updated_at": s.now()}).Error
}

// Get ritorna una richiesta.
func (s *Store) Get(id uint) (*model.Approval, error) {
	var a model.Approval
	err := s.db.First(&a, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNonTrovata
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// decidi passa la richiesta da pending a esito, una volta sola: due
// decisioni concorrenti (due persone, una persona e la scadenza) non
// possono vincere entrambe. Con perPersona la richiesta deve anche essere
// ancora nei tempi: dopo la scadenza decide solo la scadenza. Ritorna false
// se la richiesta non era più aperta.
func (s *Store) decidi(id uint, esito model.ApprovalStatus, da, via, commento string, perPersona bool) (bool, error) {
	ora := s.now()
	q := s.db.Model(&model.Approval{}).Where("id = ? AND status = ?", id, model.ApprovalPending)
	if perPersona {
		q = q.Where("expires_at > ?", ora)
	}
	res := q.Updates(map[string]any{
		"status": esito, "decided_by": da, "decided_via": via, "comment": commento,
		"decided_at": ora, "updated_at": ora,
	})
	return res.RowsAffected == 1, res.Error
}

// annulla chiude una richiesta ancora aperta che non vale più (i dati da
// approvare sono cambiati).
func (s *Store) annulla(id uint, motivo string) error {
	ora := s.now()
	return s.db.Model(&model.Approval{}).Where("id = ? AND status = ?", id, model.ApprovalPending).
		Updates(map[string]any{
			"status": model.ApprovalCancelled, "decided_by": "sistema", "decided_via": "system",
			"comment": tronca(motivo, 1000), "decided_at": ora, "updated_at": ora,
		}).Error
}

// scadute ritorna gli ID delle richieste aperte oltre la scadenza.
func (s *Store) scadute(limite int) ([]uint, error) {
	var ids []uint
	err := s.db.Model(&model.Approval{}).Where("status = ? AND expires_at <= ?", model.ApprovalPending, s.now()).
		Order("id").Limit(limite).Pluck("id", &ids).Error
	return ids, err
}

// annullaRun annulla le richieste ancora aperte del run.
func (s *Store) annullaRun(runID uint, motivo string) error {
	ora := s.now()
	return s.db.Model(&model.Approval{}).Where("run_id = ? AND status = ?", runID, model.ApprovalPending).
		Updates(map[string]any{
			"status": model.ApprovalCancelled, "decided_by": "sistema", "decided_via": "system",
			"comment": tronca(motivo, 1000), "decided_at": ora, "updated_at": ora,
		}).Error
}

// daApplicare ritorna le richieste del run già decise (o scadute) il cui
// nodo nel run è ancora WAITING: sono decisioni non ancora applicate.
func (s *Store) daApplicare(runID uint) ([]model.Approval, error) {
	var decise []model.Approval
	err := s.db.Where("run_id = ? AND status IN ?", runID,
		[]model.ApprovalStatus{model.ApprovalApproved, model.ApprovalRejected, model.ApprovalExpired}).
		Find(&decise).Error
	if err != nil || len(decise) == 0 {
		return nil, err
	}
	var out []model.Approval
	for _, a := range decise {
		var n int64
		if err := s.db.Model(&model.NodeRun{}).
			Where("run_id = ? AND node_id = ? AND iterazione = ? AND status = ?", runID, a.NodeID, a.Iterazione, model.RunWaiting).
			Count(&n).Error; err != nil {
			return nil, err
		}
		if n > 0 {
			out = append(out, a)
		}
	}
	return out, nil
}
