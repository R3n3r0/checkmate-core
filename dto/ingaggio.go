package dto

import (
	"time"

	"go-va-continous-scanner/model"
)

// Gli ingaggi/perimetro (model.Engagement, docs/DESIGN-AUDIT-PRODOTTO.md §1)
// come li scambia la console. Regola ferma (§2.5): nei dto non compaiono MAI
// i VALORI dei segreti, solo i NOMI dei riferimenti (lo schema NOME@host di
// PLUGIN_SECRET_HOSTS). Nessun dto porta una credenziale.

// EngagementRequest è il body di creazione (POST /api/engagements) di un
// ingaggio. Rispecchia engagementstore.Richiesta: il controller lo converte,
// e la validazione (team, target con OpzioniPerimetro, finestre, livello,
// riferimenti NOME@host) sta nel package dello store.
type EngagementRequest struct {
	// Team è il team dell'ingaggio; se vuoto, il team di default dell'accesso
	// (teamScelto). Deve essere uno che chi crea gestisce.
	Team string `json:"team"`
	// Nome e Descrizione sono quelli che la console mostra.
	Nome        string `json:"nome"`
	Descrizione string `json:"descrizione"`
	// Targets è il perimetro: domini, host, *.dominio, IP o reti CIDR.
	Targets []string `json:"targets"`
	// Finestre sono le finestre temporali (sintassi policy.ParseFinestra, fuso
	// IANA obbligatorio); vuota, l'ingaggio vale a ogni ora.
	Finestre []string `json:"finestre"`
	// Livello è la soglia di intrusività ("passivo" o "attivo-non-distruttivo").
	Livello string `json:"livello"`
	// RiferimentiSegreti sono i legami NOME@host: SOLO nomi di variabili e
	// host, mai valori.
	RiferimentiSegreti []string `json:"riferimenti_segreti"`
}

// EngagementApproveRequest è il body di POST /api/engagements/:id/approve: un
// commento facoltativo per l'audit. Chi approva lo dice Guard (una persona
// diversa da chi ha creato l'ingaggio, §2.4).
type EngagementApproveRequest struct {
	Comment string `json:"comment"`
}

// EngagementDTO è un ingaggio come lo mostra la console. Non porta mai valori
// di segreti: RiferimentiSegreti sono solo i nomi NOME@host.
type EngagementDTO struct {
	ID                 uint                   `json:"id"`
	Team               string                 `json:"team"`
	Nome               string                 `json:"nome"`
	Descrizione        string                 `json:"descrizione"`
	Targets            []string               `json:"targets"`
	Finestre           []string               `json:"finestre"`
	Livello            string                 `json:"livello"`
	Stato              model.EngagementStatus `json:"stato"`
	RiferimentiSegreti []string               `json:"riferimenti_segreti"`
	Versione           uint                   `json:"versione"`
	CreatoDa           string                 `json:"creato_da,omitempty"`
	ApprovatoDa        string                 `json:"approvato_da,omitempty"`
	ApprovatoIl        *time.Time             `json:"approvato_il,omitempty"`
	CreatedAt          time.Time              `json:"created_at"`
	UpdatedAt          time.Time              `json:"updated_at"`
	// CanApprove dice se chi chiede può approvare ora l'ingaggio (è in bozza e
	// non l'ha creato lui); Reason spiega perché no. La console mostra o
	// nasconde il pulsante; l'approvazione lo ricontrolla nello store
	// (ErrAutoApprovazione).
	CanApprove bool   `json:"can_approve"`
	Reason     string `json:"reason,omitempty"`
}

// EngagementListResponse è l'elenco degli ingaggi (GET /api/engagements).
type EngagementListResponse struct {
	Items []EngagementDTO `json:"items"`
}

// EngagementRunDTO è un run legato all'ingaggio nei risultati: l'essenziale,
// senza l'output (lo si legge dal dettaglio del run, con il suo perimetro).
type EngagementRunDTO struct {
	ID         uint            `json:"id"`
	WorkflowID uint            `json:"workflow_id"`
	Status     model.RunStatus `json:"status"`
	Error      string          `json:"error,omitempty"`
	StartedAt  time.Time       `json:"started_at"`
	// FinishedAt è la fine del run; assente finché è in corso o in attesa.
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	// IngaggioVersione è la revisione dell'ingaggio con cui il run è partito:
	// se è minore della Versione attuale l'ingaggio è stato modificato dopo il
	// lancio (l'approvazione del nodo è stata invalidata, §2.4).
	IngaggioVersione uint `json:"ingaggio_versione,omitempty"`
}

// EngagementPreview è l'anteprima di ciò che l'ingaggio impone a un run che vi
// si lega: il perimetro, le finestre e la soglia che lo stadio dell'ingaggio di
// policy.Decidi applicherebbe, più gli avvisi di configurazione (per esempio un
// ingaggio non ancora attivo, da cui nessun run parte). Non chiama la rete: è
// una lettura dell'ingaggio salvato.
type EngagementPreview struct {
	Stato    model.EngagementStatus `json:"stato"`
	Targets  []string               `json:"targets"`
	Finestre []string               `json:"finestre"`
	Livello  string                 `json:"livello"`
	// Avvisi sono note per la console (per esempio: l'ingaggio non è attivo,
	// non ha finestre e vale a ogni ora, o un run è partito con una versione
	// ormai superata dell'ingaggio).
	Avvisi []string `json:"avvisi,omitempty"`
}

// EngagementResults è la risposta di GET /api/engagements/:id/results:
// l'ingaggio, l'anteprima di ciò che impone e i run che vi sono legati.
type EngagementResults struct {
	Engagement EngagementDTO      `json:"engagement"`
	Preview    EngagementPreview  `json:"preview"`
	Runs       []EngagementRunDTO `json:"runs"`
}
