package findings

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"

	"gorm.io/gorm"
)

// Il triage è la decisione di una persona su un finding (model.TriageState):
// preso in carico, rischio accettato, falso positivo, corretto in attesa di
// verifica. Sta nelle colonne del finding, accanto allo stato open/resolved
// che resta dei run, con una storia (model.FindingTriageEvent) e i commenti
// (model.FindingComment). Le regole con cui i due si incrociano sono in
// docs/plugin-dev/03-findings.md, «Il triage».

// Limiti del triage.
const (
	MaxTriageReason       = 1000
	MaxAssignee           = 200
	MaxCommentRunes       = 4000
	MaxCommentsPerFinding = 1000
	// MaxBulkTriage è il massimo di finding in una modifica in blocco.
	MaxBulkTriage = 500
	// MaxTriageHistory è il massimo di voci della storia restituite.
	MaxTriageHistory = 1000
	// MaxExpiresWithin è il massimo di giorni del filtro expires_within.
	MaxExpiresWithin = 366
	// ExpiringDays è la finestra dei rischi accettati «in scadenza» della
	// dashboard.
	ExpiringDays = 30
)

// Valori del filtro triage oltre agli stati: active esclude i rischi
// accettati (non scaduti) e i falsi positivi, suppressed tiene solo quelli.
const (
	TriageActive     = "active"
	TriageSuppressed = "suppressed"
)

var (
	// ErrTriageInvalid segnala una richiesta di triage non valida (400).
	ErrTriageInvalid = errors.New("triage non valido")
	// ErrTriageConflict segnala una modifica incompatibile con lo stato del
	// finding (409): presa in carico o correzione di un finding risolto,
	// troppi commenti.
	ErrTriageConflict = errors.New("triage incompatibile con il finding")
)

func triageInvalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrTriageInvalid, fmt.Sprintf(format, a...))
}

// statoEffettivo è lo stato di triage com'è adesso: un rischio accettato la
// cui scadenza è passata vale già none, anche prima che ScadiTriage riscriva
// la riga. Vuoto (righe salvate prima del triage) vale none.
func statoEffettivo(st model.TriageState, scade *time.Time, ora time.Time) model.TriageState {
	switch {
	case st == "":
		return model.TriageNone
	case st == model.TriageAcceptedRisk && scade != nil && !ora.Before(*scade):
		return model.TriageNone
	}
	return st
}

// Soppresso dice se il finding è, adesso, un falso positivo o un rischio
// accettato non scaduto: la stessa regola di triage=suppressed.
func Soppresso(f model.Finding, ora time.Time) bool {
	tr := statoEffettivo(f.TriageState, f.TriageExpiresAt, ora)
	return tr == model.TriageFalsePositive || tr == model.TriageAcceptedRisk
}

// condAttivo è la condizione SQL dei finding attivi: né falsi positivi né
// rischi accettati non scaduti. Come inRitardo confronta con un istante
// calcolato qui: vale uguale su SQLite, MySQL e Postgres.
func condAttivo(ora time.Time) (string, []any) {
	return "(triage_state NOT IN (?, ?) OR (triage_state = ? AND triage_expires_at <= ?))",
		[]any{model.TriageFalsePositive, model.TriageAcceptedRisk, model.TriageAcceptedRisk, ora.UTC()}
}

// condSoppresso è il complemento di condAttivo.
func condSoppresso(ora time.Time) (string, []any) {
	return "(triage_state = ? OR (triage_state = ? AND triage_expires_at > ?))",
		[]any{model.TriageFalsePositive, model.TriageAcceptedRisk, ora.UTC()}
}

// parseTriageFilters legge triage, assignee ed expires_within.
func parseTriageFilters(f *Filter, get func(string) string) error {
	switch t := strings.ToLower(strings.TrimSpace(get("triage"))); t {
	case "":
	case TriageActive, TriageSuppressed:
		f.Triage = t
	default:
		if !model.TriageState(t).Valid() {
			return fmt.Errorf("%w: triage deve essere none, acknowledged, accepted_risk, false_positive, fixed_pending_verification, active o suppressed", ErrInvalidFilter)
		}
		f.Triage = t
	}
	f.Assignee = strings.TrimSpace(get("assignee"))
	n, err := parseInt(get("expires_within"), "expires_within", 0)
	if err != nil {
		return err
	}
	if n < 0 || n > MaxExpiresWithin {
		return fmt.Errorf("%w: expires_within deve essere fra 1 e %d giorni", ErrInvalidFilter, MaxExpiresWithin)
	}
	f.ExpiresWithin = n
	return nil
}

// triageFiltered aggiunge a q i filtri sul triage, con lo stato effettivo
// all'istante ora.
func triageFiltered(q *gorm.DB, f Filter, ora time.Time) *gorm.DB {
	ora = ora.UTC()
	switch f.Triage {
	case "":
	case TriageActive:
		c, args := condAttivo(ora)
		q = q.Where(c, args...)
	case TriageSuppressed:
		c, args := condSoppresso(ora)
		q = q.Where(c, args...)
	case string(model.TriageNone):
		q = q.Where("(triage_state = ? OR (triage_state = ? AND triage_expires_at <= ?))", model.TriageNone, model.TriageAcceptedRisk, ora)
	case string(model.TriageAcceptedRisk):
		q = q.Where("triage_state = ? AND triage_expires_at > ?", model.TriageAcceptedRisk, ora)
	default:
		q = q.Where("triage_state = ?", f.Triage)
	}
	switch f.Assignee {
	case "":
	case NoValue:
		q = q.Where("assignee = ?", "")
	default:
		q = q.Where("assignee = ?", f.Assignee)
	}
	if f.ExpiresWithin > 0 {
		q = q.Where("triage_state = ? AND triage_expires_at > ? AND triage_expires_at <= ?",
			model.TriageAcceptedRisk, ora, ora.AddDate(0, 0, f.ExpiresWithin))
	}
	return q
}

// conTriage porta il triage di un finding allo stato effettivo: un rischio
// accettato scaduto risulta none, senza motivo né scadenza.
func conTriage(d dto.FindingDTO, ora time.Time) dto.FindingDTO {
	if st := statoEffettivo(d.TriageState, d.TriageExpiresAt, ora); st != d.TriageState {
		d.TriageState = st
		if st == model.TriageNone {
			d.TriageReason, d.TriageExpiresAt = "", nil
		}
	}
	return d
}
