package model

import "time"

// ApprovalStatus è lo stato di una richiesta di approvazione del nodo
// approval-gate@builtin (services/approvals).
type ApprovalStatus string

const (
	// ApprovalPending: nessuno ha ancora deciso, il run è in attesa.
	ApprovalPending ApprovalStatus = "pending"
	// ApprovalApproved e ApprovalRejected: decisione presa da una persona,
	// dalla console o con un link firmato.
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalRejected ApprovalStatus = "rejected"
	// ApprovalExpired: la scadenza è passata senza una decisione; il nodo
	// prosegue come dice on_timeout.
	ApprovalExpired ApprovalStatus = "expired"
	// ApprovalCancelled: il run non può più proseguire (workflow cambiato o
	// cancellato mentre aspettava). Nessuna decisione vale più.
	ApprovalCancelled ApprovalStatus = "cancelled"
)

// Approval è una richiesta di approvazione aperta da un nodo
// approval-gate@builtin. Il run che la apre resta WAITING finché qualcuno
// decide o la richiesta scade; la decisione fa proseguire lo stesso run.
//
// RunID è il run che la richiesta tiene fermo: una ripresa (ResumedFrom) che
// ritrova la richiesta ancora aperta la sposta su di sé, così la decisione
// fa proseguire il run giusto.
type Approval struct {
	ID         uint `gorm:"primaryKey"`
	WorkflowID uint `gorm:"not null;index"`
	RunID      uint `gorm:"not null;index"`
	NodeID     uint `gorm:"not null;index"`
	// OriginRunID è il run che ha aperto la richiesta: non cambia con le
	// riprese e serve a ritrovarla lungo la catena ResumedFrom.
	OriginRunID uint           `gorm:"not null;index"`
	Status      ApprovalStatus `gorm:"type:varchar(20);not null;index"`
	Title       string         `gorm:"type:varchar(200);not null"`
	// Message è il testo per chi decide, dalla config del nodo. I campi di
	// testo lungo non hanno un tipo esplicito: GORM sceglie text su SQLite e
	// Postgres e longtext su MySQL (vedi NodeRun.Output).
	Message string
	// Summary è un riassunto, al massimo qualche KiB, dei dati arrivati
	// all'ingresso del nodo: ciò su cui si decide.
	Summary string
	// InputHash è lo sha256 del JSON canonico dei dati arrivati
	// all'ingresso quando la richiesta è stata aperta: la decisione vale
	// solo per quei dati. Se il nodo si riesegue con dati diversi (una
	// ripresa che ha rieseguito i nodi a monte) serve una richiesta nuova.
	InputHash string `gorm:"type:varchar(64)"`
	// ApproverRole è il ruolo minimo per decidere (operator o admin);
	// Approvers, se non vuota, è l'elenco (JSON) delle email SSO ammesse.
	ApproverRole string `gorm:"type:varchar(20);not null"`
	Approvers    string
	// SignedLinks: la richiesta ha link firmati che decidono senza login.
	SignedLinks bool `gorm:"not null;default:false"`
	// OnTimeout è cosa fa il nodo alla scadenza: reject o fail.
	OnTimeout string `gorm:"type:varchar(20);not null"`
	// NonceHash è lo sha256 del nonce dei link firmati: un link vale solo
	// per questa richiesta, e non si ricostruisce dal database.
	NonceHash string    `gorm:"type:varchar(64)"`
	ExpiresAt time.Time `gorm:"not null;index"`
	// DecidedBy è chi ha deciso: l'email SSO, "token API", "link firmato" o
	// "scadenza". DecidedVia: console, link o timeout.
	DecidedBy  string `gorm:"type:varchar(320)"`
	DecidedVia string `gorm:"type:varchar(20)"`
	Comment    string `gorm:"type:varchar(1000)"`
	DecidedAt  *time.Time
	// Kind è chi ha aperto la richiesta: "" il nodo approval-gate,
	// ApprovalKindPolicy una regola di policy con esito "approvazione"
	// (docs/DESIGN-POLICY.md §6, passo 7) prima che il nodo parta.
	Kind string `gorm:"type:varchar(20);not null;default:''"`
	// Iterazione è il giro del ciclo del nodo ("" fuori dai cicli, come
	// NodeRun.Iterazione): una richiesta della policy vale per un giro solo.
	Iterazione string `gorm:"type:varchar(60);not null;default:''"`
	// Rule è l'ID della regola di policy che ha chiesto l'approvazione
	// ("db:N"); vuota per approval-gate.
	Rule string `gorm:"type:varchar(64);not null;default:''"`
	// RequestedBy è chi risponde del run, per le richieste della policy (chi
	// l'ha lanciato, i richiedenti dei run che una ripresa riprende, chi ha
	// creato il token API con cui è stato lanciato),
	// in identita.Codifica: "persona:sub=<subject>;email=<email>",
	// "apikey:id=<ID>;nome=<nome>", "token" (API_TOKEN o ADMIN_TOKEN), per
	// un trigger chi l'ha creato, o "ignoto" se il trigger è di prima che
	// lo si salvasse. Non può decidere la richiesta. Vuoto per un lancio
	// senza credenziali e per approval-gate.
	RequestedBy string `gorm:"type:varchar(2000);not null;default:''"`
	// PromemoriaPolicyInviatoAt è quando è partito il promemoria pre-scadenza
	// di una richiesta della policy (services/notifier, acceso dalle
	// impostazioni): NULL finché non è stato mandato. Un UPDATE condizionato
	// su questa colonna (da NULL) garantisce un solo promemoria per richiesta,
	// anche con più istanze del server. Non si usa per il gate.
	PromemoriaPolicyInviatoAt *time.Time `gorm:"index"`
	CreatedAt                 time.Time
	UpdatedAt                 time.Time
}

// ApprovalKindPolicy è Approval.Kind di una richiesta aperta dalla policy.
const ApprovalKindPolicy = "policy"

// ApprovalKindEngagement è Approval.Kind di una richiesta che approva un
// ingaggio (model.Engagement) dalla bozza all'attivo: stesso meccanismo di
// puoDecidere/RequestedBy delle richieste della policy (chi crea l'ingaggio
// non può approvarlo).
const ApprovalKindEngagement = "ingaggio"
