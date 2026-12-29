package model

import "time"

// Un Finding è la memoria di un plugincontract.Finding fra un run e l'altro:
// nasce la prima volta che un workflow lo riporta, resta aperto finché i run
// successivi continuano a vederlo e passa a risolto quando un run riuscito non
// lo riporta più. Niente gorm.Model: un finding non si cancella con soft-delete,
// cambia stato, e la sua storia sta nei FindingEvent.

// FindingStatus è lo stato di un finding.
type FindingStatus string

const (
	FindingOpen     FindingStatus = "open"
	FindingResolved FindingStatus = "resolved"
)

// FindingEventType è il tipo di un evento nella storia di un finding.
type FindingEventType string

const (
	// FindingEventNew: il finding compare per la prima volta.
	FindingEventNew FindingEventType = "new"
	// FindingEventResolved: un run riuscito non l'ha più riportato.
	FindingEventResolved FindingEventType = "resolved"
	// FindingEventChanged: ancora aperto, ma con gravità o titolo diversi.
	FindingEventChanged FindingEventType = "changed"
	// FindingEventReopened: era risolto ed è ricomparso.
	FindingEventReopened FindingEventType = "reopened"
)

// Finding è un finding persistito, unico per (workflow, fingerprint).
//
// Key e References hanno un nome di colonna proprio perché "key" e
// "references" sono parole riservate in MySQL: gorm le quota, ma una Where
// scritta a mano no.
type Finding struct {
	ID          uint   `gorm:"primaryKey"`
	Fingerprint string `gorm:"type:varchar(64);not null;uniqueIndex:idx_finding_wf_fp,priority:2"`
	WorkflowID  uint   `gorm:"not null;uniqueIndex:idx_finding_wf_fp,priority:1"`
	Asset       string `gorm:"type:varchar(255);not null;index"`
	// Host è la macchina dell'asset (findings.HostOf): 127.0.0.1 per
	// 127.0.0.1, http://127.0.0.1:18765 e http://127.0.0.1:18765/. Serve a
	// raggruppare e non fa parte dell'identità, che resta (asset, kind, key).
	// Vuoto per gli asset che non sono un host (workflow, una CVE).
	Host     string `gorm:"type:varchar(255);not null;default:'';index"`
	Kind     string `gorm:"type:varchar(100);not null;index"`
	Key      string `gorm:"column:finding_key;type:varchar(255);not null"`
	Severity string `gorm:"type:varchar(10);not null"`
	// SeverityRank è Severity come numero (info=0 … critical=4): serve a
	// ordinare e a filtrare per gravità minima senza CASE nelle query.
	SeverityRank int    `gorm:"not null;index"`
	Title        string `gorm:"type:varchar(500);not null"`
	Detail       string
	Port         int    `gorm:"not null;default:0"`
	Protocol     string `gorm:"type:varchar(20)"`
	// Evidence e References sono JSON (oggetto e lista di stringhe).
	Evidence   string
	References string        `gorm:"column:refs"`
	Status     FindingStatus `gorm:"type:varchar(10);not null;index"`
	FirstSeen  time.Time     `gorm:"not null"`
	LastSeen   time.Time     `gorm:"not null;index"`
	ResolvedAt *time.Time
	LastRunID  uint `gorm:"not null;default:0"`
	// NodeID è il nodo che ha prodotto il finding l'ultima volta. Un run
	// riuscito risolve solo i finding dei nodi che ha eseguito davvero: un
	// ramo saltato (filtro, router) non ha visto nulla, quindi non risolve
	// nulla. 0 = finding salvato prima che si registrasse il nodo.
	NodeID uint `gorm:"not null;default:0"`
	// Scope è l'ambito del run che ha visto il finding l'ultima volta
	// (WorkflowRun.Scope, l'impronta dei parametri): un run risolve solo i
	// finding del suo ambito, così lo stesso workflow lanciato su un altro
	// dominio non chiude quelli del primo. Vuoto per un workflow senza
	// parametri. Non fa parte dell'identità: se due ambiti vedono lo stesso
	// finding, appartiene all'ultimo che l'ha visto.
	Scope string `gorm:"type:varchar(64);not null;default:'';index"`

	// Il triage è la decisione di una persona sul finding, separata dal
	// ciclo di vita che decidono i run (Status): vedi TriageState. Le
	// colonne sono arrivate dopo, con un default, così i finding già
	// salvati partono da "none".
	TriageState TriageState `gorm:"type:varchar(30);not null;default:'none';index"`
	// TriageReason è il motivo (obbligatorio per accepted_risk e
	// false_positive), TriageExpiresAt la scadenza dell'accettazione del
	// rischio: passata quella il finding torna a "none".
	TriageReason    string     `gorm:"type:varchar(1000);not null;default:''"`
	TriageExpiresAt *time.Time `gorm:"index"`
	// Assignee è chi se ne occupa: testo libero o l'utente SSO.
	Assignee        string `gorm:"type:varchar(200);not null;default:'';index"`
	TriageUpdatedAt *time.Time
	// TriageUpdatedBy è chi ha fatto l'ultima modifica, come nell'audit
	// log; TriageSystemActor per i cambi automatici.
	TriageUpdatedBy string `gorm:"type:varchar(320);not null;default:''"`
}

// FindingEvent è un passaggio nella storia di un finding. Asset, titolo e
// gravità sono copiati al momento dell'evento: il finding nel frattempo può
// essere cambiato, l'evento racconta com'era allora. WorkflowID è ridondante
// rispetto al finding ma permette di filtrare gli eventi senza join.
type FindingEvent struct {
	ID         uint             `gorm:"primaryKey"`
	FindingID  uint             `gorm:"not null;index"`
	WorkflowID uint             `gorm:"not null;index"`
	RunID      uint             `gorm:"not null;default:0"`
	Type       FindingEventType `gorm:"type:varchar(10);not null;index"`
	Severity   string           `gorm:"type:varchar(10);not null"`
	Asset      string           `gorm:"type:varchar(255);not null"`
	Title      string           `gorm:"type:varchar(500);not null"`
	CreatedAt  time.Time        `gorm:"not null;index"`
}
