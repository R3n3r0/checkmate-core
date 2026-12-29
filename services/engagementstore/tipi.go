package engagementstore

import (
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"
)

// Richiesta è un ingaggio da creare o da sostituire.
type Richiesta struct {
	Team        string `json:"team"`
	Nome        string `json:"nome"`
	Descrizione string `json:"descrizione"`
	// Targets è il perimetro: voci (domini, host, *.dominio, IP, reti CIDR)
	// lette con policy.OpzioniPerimetro.
	Targets []string `json:"targets"`
	// Finestre sono le finestre temporali (sintassi policy.ParseFinestra, fuso
	// IANA obbligatorio); vuota, l'ingaggio vale a ogni ora.
	Finestre []string `json:"finestre"`
	// Livello è la soglia di intrusività ("passivo" o
	// "attivo-non-distruttivo").
	Livello string `json:"livello"`
	// RiferimentiSegreti sono i legami NOME@host (schema PLUGIN_SECRET_HOSTS):
	// SOLO nomi di variabili e host, mai valori.
	RiferimentiSegreti []string `json:"riferimenti_segreti"`
}

// Vista è un ingaggio come lo mostra la console: mai valori di segreti, solo i
// nomi dei riferimenti.
type Vista struct {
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
}

// lista legge una colonna con le voci separate da virgole.
func lista(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

// listaFinestre legge la colonna Finestre (separatore ";", come
// PolicyRule.Windows: una finestra ha virgole fra i giorni).
func listaFinestre(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, policy.SeparatoreFinestre)
}

// VistaDi converte la riga.
func VistaDi(e model.Engagement) Vista {
	v := Vista{
		ID: e.ID, Team: e.Team, Nome: e.Nome, Descrizione: e.Descrizione,
		Targets: lista(e.Targets), Finestre: listaFinestre(e.Finestre), Livello: e.Livello,
		Stato: e.Stato, RiferimentiSegreti: lista(e.RiferimentiSegreti), Versione: e.Versione,
		CreatoDa: e.CreatoDa, ApprovatoDa: e.ApprovatoDa,
		CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt,
	}
	if e.ApprovatoIl != nil {
		t := *e.ApprovatoIl
		v.ApprovatoIl = &t
	}
	return v
}

// ingaggioDi proietta una riga in policy.Ingaggio (il tipo stdlib-only che lo
// stadio decidiIngaggio valuta). Un errore dice che l'ingaggio è malformato:
// chi lo chiede per una decisione lo tratta fail-closed. La modalità applica
// per l'offensivo la impone lo stadio (decidiIngaggio), non qui.
func ingaggioDi(e model.Engagement) (*policy.Ingaggio, error) {
	modelli, err := policy.ParseModelliIngaggio(e.Targets)
	if err != nil {
		return nil, fmt.Errorf("perimetro: %w", err)
	}
	finestre, err := policy.ParseFinestreIngaggio(e.Finestre)
	if err != nil {
		return nil, fmt.Errorf("finestre: %w", err)
	}
	liv, err := policy.ParseLivelloIngaggio(e.Livello)
	if err != nil {
		return nil, err
	}
	return &policy.Ingaggio{
		ID: e.ID, Versione: e.Versione, Nome: e.Nome, Descrizione: e.Descrizione,
		Modelli: modelli, Finestre: finestre, Livello: liv,
	}, nil
}
