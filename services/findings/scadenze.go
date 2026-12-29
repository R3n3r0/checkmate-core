package findings

import (
	"fmt"
	"sync"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"

	"gorm.io/gorm"
)

// eventoSistema è una voce della storia scritta dall'host: f è la riga prima
// del cambio.
func eventoSistema(f *model.Finding, a model.TriageState, causa model.TriageCause, runID uint, ora time.Time) model.FindingTriageEvent {
	return model.FindingTriageEvent{
		FindingID: f.ID, WorkflowID: f.WorkflowID, FromState: f.TriageState, ToState: a,
		FromAssignee: f.Assignee, ToAssignee: f.Assignee, Reason: f.TriageReason, ExpiresAt: f.TriageExpiresAt,
		Actor: model.TriageSystemActor, Cause: causa, RunID: runID, CreatedAt: ora,
	}
}

// ScadiTriage riporta a none i rischi accettati la cui scadenza è passata,
// con una voce nella storia per ciascuno. Ritorna quanti ne ha riportati.
// Le letture li trattano già come none (statoEffettivo): questa li
// riscrive, così la storia dice quando è successo.
func (s *Store) ScadiTriage() (int, error) {
	ora := s.now()
	n := 0
	for {
		var rows []model.Finding
		if err := s.db.Select("id, workflow_id, triage_state, triage_reason, triage_expires_at, assignee").
			Where("triage_state = ? AND triage_expires_at <= ?", model.TriageAcceptedRisk, ora.UTC()).
			Order("id asc").Limit(chunk).Find(&rows).Error; err != nil {
			return n, err
		}
		if len(rows) == 0 {
			return n, nil
		}
		k, err := s.scadi(rows, ora)
		n += k
		if err != nil {
			return n, err
		}
		if len(rows) < chunk {
			return n, nil
		}
	}
}

// scadi riporta a none le righe lette da ScadiTriage, una per una, solo se
// sono ancora un rischio accettato scaduto: una modifica arrivata fra la
// lettura e la scrittura (un rinnovo con una nuova scadenza, un falso
// positivo) non va sovrascritta, e per quella riga non si scrive nella
// storia una scadenza che non c'è stata. Ritorna quante righe ha riportato.
func (s *Store) scadi(rows []model.Finding, ora time.Time) (int, error) {
	n := 0
	err := s.db.Transaction(func(tx *gorm.DB) error {
		events := make([]model.FindingTriageEvent, 0, len(rows))
		for i := range rows {
			res := tx.Model(&model.Finding{}).
				Where("id = ? AND triage_state = ? AND triage_expires_at <= ?", rows[i].ID, model.TriageAcceptedRisk, ora.UTC()).
				Updates(resetTriage(ora))
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				continue
			}
			events = append(events, eventoSistema(&rows[i], model.TriageNone, model.TriageCauseExpired, 0, ora))
		}
		if len(events) == 0 {
			return nil
		}
		n = len(events)
		return tx.CreateInBatches(&events, chunk).Error
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// resetTriage sono gli aggiornamenti che riportano il triage a none,
// tenendo l'assegnatario.
func resetTriage(ora time.Time) map[string]any {
	return map[string]any{
		"triage_state": model.TriageNone, "triage_reason": "", "triage_expires_at": nil,
		"triage_updated_at": ora, "triage_updated_by": model.TriageSystemActor,
	}
}

// AvviaScadenzeTriage chiama ScadiTriage subito e poi ogni intervallo, in
// background, finché non si chiama la funzione ritornata.
func (s *Store) AvviaScadenzeTriage(ogni time.Duration) (ferma func()) {
	done := make(chan struct{})
	var once sync.Once
	go func() {
		t := time.NewTicker(ogni)
		defer t.Stop()
		for {
			if n, err := s.ScadiTriage(); err != nil {
				logger.LogErrorWithLine(err, "scadenza dei rischi accettati")
			} else if n > 0 {
				logger.LogInfo(fmt.Sprintf("rischi accettati scaduti, tornati da valutare: %d", n))
			}
			select {
			case <-done:
				return
			case <-t.C:
			}
		}
	}()
	return func() { once.Do(func() { close(done) }) }
}

// TriageEventDTO converte una voce della storia nel formato dell'API.
func TriageEventDTO(e *model.FindingTriageEvent) dto.TriageEventDTO {
	return dto.TriageEventDTO{
		ID: e.ID, FindingID: e.FindingID, FromState: e.FromState, ToState: e.ToState,
		FromAssignee: e.FromAssignee, ToAssignee: e.ToAssignee, Reason: e.Reason, ExpiresAt: e.ExpiresAt,
		Actor: e.Actor, Cause: e.Cause, RunID: e.RunID, CreatedAt: e.CreatedAt,
	}
}

// CommentDTO converte un commento nel formato dell'API.
func CommentDTO(c *model.FindingComment) dto.FindingCommentDTO {
	return dto.FindingCommentDTO{ID: c.ID, FindingID: c.FindingID, Author: c.Author, Text: c.Text, CreatedAt: c.CreatedAt}
}
