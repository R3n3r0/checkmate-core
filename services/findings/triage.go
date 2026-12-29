package findings

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"

	"gorm.io/gorm"
)

// Triage applica una modifica di triage a un finding e lo ritorna con la sua
// storia. Se non esiste l'errore è gorm.ErrRecordNotFound.
func (s *Store) Triage(id uint, req dto.TriageRequest, attore string) (*dto.FindingDetailDTO, error) {
	ora := s.now()
	c, err := leggiCambio(req, ora)
	if err != nil {
		return nil, err
	}
	err = s.db.Transaction(func(tx *gorm.DB) error {
		var row model.Finding
		if err := tx.First(&row, id).Error; err != nil {
			return err
		}
		updates, ev, err := applica(&row, c, ora, attore)
		if err != nil || updates == nil {
			return err
		}
		if err := tx.Model(&model.Finding{}).Where("id = ?", id).Updates(updates).Error; err != nil {
			return err
		}
		return tx.Create(ev).Error
	})
	if err != nil {
		return nil, err
	}
	return s.Get(id)
}

// TriageBulk applica la stessa modifica a più finding, in una transazione.
// Una richiesta non valida non tocca nulla; i finding che non esistono o che
// non accettano lo stato chiesto finiscono in Errors e gli altri cambiano.
func (s *Store) TriageBulk(req dto.BulkTriageRequest, attore string) (dto.BulkTriageResult, error) {
	return s.TriageBulkPer(req, attore, nil)
}

// TriageBulkPer è TriageBulk sui soli finding dei workflow che acc gestisce:
// gli altri (altri team e comuni) risultano non trovati, come la scrittura
// sul singolo finding che il perimetro nega a chi non lo gestisce.
func (s *Store) TriageBulkPer(req dto.BulkTriageRequest, attore string, acc *accesso.Accesso) (dto.BulkTriageResult, error) {
	out := dto.BulkTriageResult{Errors: []dto.BulkTriageError{}}
	if len(req.IDs) == 0 {
		return out, triageInvalid("ids obbligatorio")
	}
	if len(req.IDs) > MaxBulkTriage {
		return out, triageInvalid("al massimo %d finding per richiesta", MaxBulkTriage)
	}
	ids := make([]uint, 0, len(req.IDs))
	seen := make(map[uint]bool, len(req.IDs))
	for _, id := range req.IDs {
		if id == 0 {
			return out, triageInvalid("ids contiene un ID non valido")
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	ora := s.now()
	c, err := leggiCambio(req.TriageRequest, ora)
	if err != nil {
		return out, err
	}
	err = s.db.Transaction(func(tx *gorm.DB) error {
		rows := make(map[uint]*model.Finding, len(ids))
		for start := 0; start < len(ids); start += chunk {
			var part []model.Finding
			if err := s.limitaWorkflowGestiti(tx.Model(&model.Finding{}), acc, "workflow_id").
				Where("id IN ?", ids[start:min(start+chunk, len(ids))]).Find(&part).Error; err != nil {
				return err
			}
			for i := range part {
				rows[part[i].ID] = &part[i]
			}
		}
		var events []model.FindingTriageEvent
		for _, id := range ids {
			row, ok := rows[id]
			if !ok {
				out.Errors = append(out.Errors, dto.BulkTriageError{ID: id, Error: "finding non trovato"})
				continue
			}
			updates, ev, err := applica(row, c, ora, attore)
			switch {
			case errors.Is(err, ErrTriageConflict):
				out.Errors = append(out.Errors, dto.BulkTriageError{ID: id, Error: err.Error()})
				continue
			case err != nil:
				return err
			case updates == nil:
				out.Unchanged++
				continue
			}
			if err := tx.Model(&model.Finding{}).Where("id = ?", id).Updates(updates).Error; err != nil {
				return err
			}
			events = append(events, *ev)
			out.Updated++
		}
		if len(events) > 0 {
			return tx.CreateInBatches(&events, chunk).Error
		}
		return nil
	})
	if err != nil {
		return dto.BulkTriageResult{Errors: []dto.BulkTriageError{}}, err
	}
	return out, nil
}

// AddComment aggiunge un commento a un finding. Se il finding non esiste
// l'errore è gorm.ErrRecordNotFound.
func (s *Store) AddComment(id uint, text, autore string) (*dto.FindingCommentDTO, error) {
	text = strings.TrimSpace(text)
	switch {
	case text == "":
		return nil, triageInvalid("testo del commento obbligatorio")
	case !testoValido(text, true):
		return nil, triageInvalid("il commento contiene caratteri non ammessi")
	case utf8.RuneCountInString(text) > MaxCommentRunes:
		return nil, triageInvalid("commento oltre %d caratteri", MaxCommentRunes)
	}
	var out model.FindingComment
	err := s.db.Transaction(func(tx *gorm.DB) error {
		var row model.Finding
		if err := tx.Select("id, workflow_id").First(&row, id).Error; err != nil {
			return err
		}
		var n int64
		if err := tx.Model(&model.FindingComment{}).Where("finding_id = ?", id).Count(&n).Error; err != nil {
			return err
		}
		if n >= MaxCommentsPerFinding {
			return fmt.Errorf("%w: il finding ha già %d commenti", ErrTriageConflict, MaxCommentsPerFinding)
		}
		out = model.FindingComment{FindingID: id, WorkflowID: row.WorkflowID, Author: autore, Text: text, CreatedAt: s.now()}
		return tx.Create(&out).Error
	})
	if err != nil {
		return nil, err
	}
	d := CommentDTO(&out)
	return &d, nil
}

// TriageHistory ritorna la storia del triage di un finding, dalla voce più
// recente. Se il finding non esiste l'errore è gorm.ErrRecordNotFound.
func (s *Store) TriageHistory(id uint) ([]dto.TriageEventDTO, error) {
	var row model.Finding
	if err := s.db.Select("id").First(&row, id).Error; err != nil {
		return nil, err
	}
	var events []model.FindingTriageEvent
	if err := s.db.Where("finding_id = ?", id).Order("id desc").Limit(MaxTriageHistory).Find(&events).Error; err != nil {
		return nil, err
	}
	out := make([]dto.TriageEventDTO, 0, len(events))
	for i := range events {
		out = append(out, TriageEventDTO(&events[i]))
	}
	return out, nil
}

// comments ritorna i commenti di un finding, dal più vecchio.
func (s *Store) comments(id uint) ([]dto.FindingCommentDTO, error) {
	var rows []model.FindingComment
	if err := s.db.Where("finding_id = ?", id).Order("id asc").Limit(MaxCommentsPerFinding).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]dto.FindingCommentDTO, 0, len(rows))
	for i := range rows {
		out = append(out, CommentDTO(&rows[i]))
	}
	return out, nil
}
