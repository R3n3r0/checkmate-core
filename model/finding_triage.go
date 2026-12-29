package model

import "time"

// TriageState è la decisione di una persona su un finding. Non sostituisce lo
// stato open/resolved, che resta dei run: un finding accettato continua a
// essere aperto finché lo scanner lo vede.
type TriageState string

const (
	// TriageNone: nessuna decisione.
	TriageNone TriageState = "none"
	// TriageAcknowledged: preso in carico, qualcuno ci sta lavorando.
	TriageAcknowledged TriageState = "acknowledged"
	// TriageAcceptedRisk: rischio accettato, con motivo e scadenza.
	TriageAcceptedRisk TriageState = "accepted_risk"
	// TriageFalsePositive: falso positivo, con motivo.
	TriageFalsePositive TriageState = "false_positive"
	// TriageFixedPending: corretto, in attesa che un run lo confermi.
	TriageFixedPending TriageState = "fixed_pending_verification"
)

// TriageStates sono gli stati di triage ammessi.
var TriageStates = []TriageState{TriageNone, TriageAcknowledged, TriageAcceptedRisk, TriageFalsePositive, TriageFixedPending}

// Valid dice se lo stato è uno di TriageStates.
func (t TriageState) Valid() bool {
	for _, v := range TriageStates {
		if v == t {
			return true
		}
	}
	return false
}

// Suppressed dice se lo stato toglie il finding dai conteggi degli aperti,
// dalle scadenze SLA e da sla-breaches: rischio accettato (non scaduto: lo
// controlla chi ha l'orologio) e falso positivo.
func (t TriageState) Suppressed() bool {
	return t == TriageAcceptedRisk || t == TriageFalsePositive
}

// TriageSystemActor è l'autore dei cambi di triage fatti dall'host: la
// scadenza di un'accettazione, la conferma di una correzione da parte di un
// run.
const TriageSystemActor = "sistema"

// TriageCause è il motivo di una voce della storia del triage.
type TriageCause string

const (
	// TriageCauseUser: modifica di una persona (API o console).
	TriageCauseUser TriageCause = "user"
	// TriageCauseExpired: l'accettazione del rischio è scaduta.
	TriageCauseExpired TriageCause = "expired"
	// TriageCauseResolved: un run ha risolto un finding preso in carico o in
	// attesa di verifica.
	TriageCauseResolved TriageCause = "resolved"
	// TriageCauseSeenAgain: un run vede ancora un finding segnato come
	// corretto.
	TriageCauseSeenAgain TriageCause = "seen_again"
	// TriageCauseEscalated: la gravità di un rischio accettato è salita.
	TriageCauseEscalated TriageCause = "escalated"
)

// FindingTriageEvent è una voce della storia del triage di un finding: stato
// e assegnatario prima e dopo, motivo e scadenza dati in quel momento, chi
// l'ha fatto e perché. Le voci non si modificano: la storia è la traccia di
// chi ha deciso cosa.
type FindingTriageEvent struct {
	ID           uint        `gorm:"primaryKey"`
	FindingID    uint        `gorm:"not null;index"`
	WorkflowID   uint        `gorm:"not null;index"`
	FromState    TriageState `gorm:"type:varchar(30);not null"`
	ToState      TriageState `gorm:"type:varchar(30);not null"`
	FromAssignee string      `gorm:"type:varchar(200);not null;default:''"`
	ToAssignee   string      `gorm:"type:varchar(200);not null;default:''"`
	Reason       string      `gorm:"type:varchar(1000);not null;default:''"`
	ExpiresAt    *time.Time
	Actor        string      `gorm:"type:varchar(320);not null;default:''"`
	Cause        TriageCause `gorm:"type:varchar(20);not null"`
	// RunID è il run che ha causato un cambio automatico, 0 altrimenti.
	RunID     uint      `gorm:"not null;default:0"`
	CreatedAt time.Time `gorm:"not null;index"`
}

// FindingComment è un commento di una persona su un finding. Come la storia
// del triage non si modifica né si cancella, se non insieme al workflow.
type FindingComment struct {
	ID         uint      `gorm:"primaryKey"`
	FindingID  uint      `gorm:"not null;index"`
	WorkflowID uint      `gorm:"not null;index"`
	Author     string    `gorm:"type:varchar(320);not null;default:''"`
	Text       string    `gorm:"not null"`
	CreatedAt  time.Time `gorm:"not null;index"`
}
