package model

import "time"

// EngagementStatus è lo stato di un Engagement (ingaggio/perimetro): il ciclo
// di vita da bozza ad attivo, poi eventualmente sospeso o chiuso. Un ingaggio
// decide le azioni di un run solo quando è "attivo" (approvato da una
// persona diversa da chi l'ha creato, services/approvals).
type EngagementStatus string

const (
	// EngagementDraft è l'ingaggio appena creato dalla console: non decide
	// ancora nulla, aspetta l'approvazione di un'altra persona.
	EngagementDraft EngagementStatus = "draft"
	// EngagementAttivo è l'ingaggio approvato: i run legati a lui si
	// decidono dentro il suo perimetro, le sue finestre e la sua soglia di
	// intrusività (services/policy).
	EngagementAttivo EngagementStatus = "attivo"
	// EngagementSospeso è l'ingaggio messo in pausa: come "chiuso" non fa
	// più partire run, ma può tornare "attivo" senza una nuova creazione.
	EngagementSospeso EngagementStatus = "sospeso"
	// EngagementChiuso è l'ingaggio terminato: non decide più nulla ed è
	// definitivo. Si tiene per l'audit.
	EngagementChiuso EngagementStatus = "chiuso"
)

// Engagement è l'ingaggio/perimetro di docs/DESIGN-AUDIT-PRODOTTO.md §1:
// l'oggetto dentro cui ogni azione (difensiva o offensiva) vive, approvato da
// una persona. Non è una PolicyRule (la validazione "consenti" vieta
// windows/effects e piuSpecifica si romperebbe, §1.1): è un oggetto dedicato,
// proiettato in policy.Fonte e in un nuovo stadio di policy.Decidi.
//
// Lo stile è quello di PolicyRule: liste separate da virgola (i cui elementi
// non contengono mai virgole), varchar dimensionati, campi di testo lungo
// senza tipo esplicito. La validazione (nomi, target con OpzioniPerimetro,
// finestre con ParseFinestra, livello di intrusività) e la normalizzazione
// del team con accesso.Normalizza stanno nel package separato (services/
// engagementstore), come per policystore: il model solo dichiara.
type Engagement struct {
	ID uint `gorm:"primaryKey"`
	// Team è il team dell'ingaggio, normalizzato come in policystore.valida
	// (minuscolo, senza spazi ai lati).
	Team string `gorm:"type:varchar(64);not null"`
	// Nome e Descrizione sono quelli che la console mostra; il motivo di una
	// decisione li cita come dati, mai come istruzioni.
	Nome        string `gorm:"type:varchar(100);not null"`
	Descrizione string `gorm:"type:varchar(500);not null;default:''"`
	// Targets è il perimetro: voci separate da virgola (domini, host,
	// *.dominio, IP, reti CIDR), lette solo con policy.OpzioniPerimetro
	// (rigoroso, reti non troppo ampie, niente link-local/metadata, niente
	// DNS). Senza tipo esplicito come PolicyRule.Targets: molte voci non
	// entrano in un varchar, e un TEXT con default non c'è in tutti i DB.
	Targets string
	// Finestre sono le finestre temporali in cui l'ingaggio fa partire i run
	// senza approvazione (policy.Finestra, testo canonico), separate da ";":
	// una finestra ha virgole fra i giorni ("sab,dom"). Fuso IANA
	// obbligatorio. Vuota, l'ingaggio vale a ogni ora.
	Finestre string `gorm:"type:varchar(2100);not null;default:''"`
	// Livello è la soglia di intrusività dell'ingaggio (policy.Intrusivita:
	// "passivo" o "attivo-non-distruttivo"); un nodo più intrusivo della
	// soglia serve un'approvazione. Il distruttivo (writes:external) non è
	// mai un livello d'ingaggio (§1.5).
	Livello string `gorm:"type:varchar(30);not null"`
	// Stato è il ciclo di vita: draft/attivo/sospeso/chiuso. Solo "attivo"
	// decide i run.
	Stato EngagementStatus `gorm:"type:varchar(20);not null;default:'draft'"`
	// RiferimentiSegreti sono le credenziali del proprietario per l'ingaggio:
	// solo NOMI di variabili legati a un host, nello schema di
	// PLUGIN_SECRET_HOSTS ("NOME@host", separati da virgola) — mai valori, mai
	// in log/motivi/console (§2.5). La variabile deve stare anche in
	// PLUGIN_ENV_ALLOW; prima di spedire un segreto il plugin chiama
	// segreti.Legato(nome, host).
	RiferimentiSegreti string `gorm:"type:varchar(3300);not null;default:''"`
	// Versione si incrementa a ogni modifica dell'ingaggio: entra
	// nell'improntaPolicy dell'approvazione del nodo (§2.4), così un ingaggio
	// cambiato dopo l'approvazione la invalida (confused deputy temporale).
	Versione uint `gorm:"not null;default:1"`
	// CreatoDa è chi ha creato l'ingaggio (email SSO o tipo di token, come
	// nell'audit log): non può approvarlo (no auto-approvazione, §2.4).
	CreatoDa string `gorm:"type:varchar(320);not null;default:''"`
	// ApprovatoDa e ApprovatoIl sono chi ha portato l'ingaggio ad "attivo" e
	// quando; vuoti finché è in bozza.
	ApprovatoDa string `gorm:"type:varchar(320);not null;default:''"`
	ApprovatoIl *time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}
