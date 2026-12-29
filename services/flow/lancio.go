package flow

import (
	"context"
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/approvals"
	"go-va-continous-scanner/services/identita"
	"go-va-continous-scanner/services/metrics"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
	"slices"
)

// lancioDelRun è chi ha lanciato il run e come, in quest'ordine:
//
//   - il lancio salvato nel run (WorkflowRun.Lancio): c'è solo per un run
//     che prosegue dopo un'approvazione (avvio.esistente), che lo continua
//     anche se a farlo proseguire è il servizio delle approvazioni, con un
//     contesto senza segno, o l'avvio del server;
//   - il segno nel contesto, messo dai controller (dal Principal) e dallo
//     scheduler (dal trigger); in una ripresa i suoi Richiedenti si
//     uniscono a quelli del lancio salvato del run ripreso (conRipreso);
//   - ripreso, il lancio salvato del run che una ripresa riprende, se chi
//     riprende non lo dice;
//   - altrimenti (i test, i run salvati prima di WorkflowRun.Lancio) ciò
//     che il run sa da sé: il trigger che l'ha lanciato, e l'origine cron
//     delle metriche.
//
// Il Soggetto salvato è quello del lancio, con i suoi team di allora: non
// si rileggono dagli utenti o dai token. Una persona tolta da un team dopo
// il lancio resta controllata con gli ambiti di quel team fino alla fine
// del run, come se il run fosse proseguito senza pausa.
// Una ripresa o una prosecuzione non ha un'Origine fra quelle della policy:
// resta quella del lancio, se c'è, o vuota.
func lancioDelRun(ctx context.Context, run model.WorkflowRun, origineMetrica string, ripreso string) runctx.Lancio {
	if l, ok := leggiLancio(run.Lancio); ok {
		return l
	}
	if l, ok := runctx.LancioDi(ctx); ok {
		return conRipreso(l, ripreso)
	}
	if l, ok := leggiLancio(ripreso); ok {
		return l
	}
	var l runctx.Lancio
	if run.TriggerID != nil {
		l.Soggetto = soggettoTrigger(*run.TriggerID)
	}
	if origineMetrica == metrics.OrigineCron {
		l.Origine = policy.OrigineCron
	}
	return l
}

// conRipreso aggiunge ai Richiedenti del lancio l di una ripresa quelli del
// lancio salvato del run ripreso (ripreso, vuoto se il run non è una
// ripresa o non l'ha salvato), dopo i suoi: chi ha lanciato il run, e chi
// ha lanciato o ripreso i run della catena prima, non approva i nodi della
// ripresa solo perché a riprendere è stata un'altra credenziale (una chiave
// API, un collega). Il lancio salvato di ogni ripresa li porta tutti, quindi
// basta il run ripreso per avere l'intera catena. Per un lancio salvato
// prima delle identità i richiedenti si ricavano dal soggetto
// (approvals.Richiedenti). Soggetto e origine restano quelli di l: la policy
// guarda chi riprende. Oltre identita.MaxCodifica le identità che non ci
// stanno restano fuori dal salvataggio, cominciando dalle più vecchie.
func conRipreso(l runctx.Lancio, ripreso string) runctx.Lancio {
	prima, ok := leggiLancio(ripreso)
	if !ok {
		return l
	}
	// L'ingaggio del run si conserva alla ripresa: se chi riprende non lo dice
	// (lancio del contesto senza ingaggio), si eredita quello del run ripreso,
	// così la ripresa resta dentro lo stesso perimetro approvato
	// (docs/DESIGN-AUDIT-PRODOTTO.md §1.6).
	if l.IngaggioID == 0 {
		l.IngaggioID, l.IngaggioVersione = prima.IngaggioID, prima.IngaggioVersione
	}
	vecchi := approvals.Richiedenti(prima)
	if len(vecchi) == 0 {
		return l
	}
	chi := slices.Clone(approvals.Richiedenti(l))
	for _, i := range vecchi {
		if !slices.Contains(chi, i) {
			chi = append(chi, i)
		}
	}
	l.Richiedenti = chi
	return l
}

// lancioSalvato è runctx.Lancio come si salva in WorkflowRun.Lancio, con
// nomi stabili.
type lancioSalvato struct {
	Tipo    string `json:"tipo,omitempty"`
	Nome    string `json:"nome,omitempty"`
	Ruolo   string `json:"ruolo,omitempty"`
	Team    string `json:"team,omitempty"`
	PerTeam bool   `json:"per_team,omitempty"`
	Origine string `json:"origine,omitempty"`
	// Richiedenti è identita.Codifica di runctx.Lancio.Richiedenti; manca
	// nei lanci salvati prima del campo (passo 7), che lo ricavano dal
	// soggetto.
	Richiedenti string `json:"richiedenti,omitempty"`
	// IngaggioID e IngaggioVersione legano il run al suo ingaggio/perimetro
	// (docs/DESIGN-AUDIT-PRODOTTO.md §1.6). Opzionali (omitempty): un lancio
	// senza, o salvato prima del campo, è un run non legato, comportamento
	// storico. Si rigiocano alle riprese, così un run ripreso resta legato
	// allo stesso ingaggio.
	IngaggioID       uint `json:"ingaggio_id,omitempty"`
	IngaggioVersione uint `json:"ingaggio_versione,omitempty"`
}

// codificaLancio è il lancio per WorkflowRun.Lancio. Un lancio vuoto (chi
// lancia non si sa) si salva comunque, "{}": la prosecuzione non lo
// scambia per un run salvato prima di WorkflowRun.Lancio.
func codificaLancio(l runctx.Lancio) string {
	s := l.Soggetto
	b, err := json.Marshal(lancioSalvato{Tipo: s.Tipo, Nome: s.Nome, Ruolo: s.Ruolo, Team: s.Team, PerTeam: s.PerTeam, Origine: l.Origine,
		Richiedenti: identita.Codifica(l.Richiedenti), IngaggioID: l.IngaggioID, IngaggioVersione: l.IngaggioVersione})
	if err != nil {
		return ""
	}
	return string(b)
}

// leggiLancio legge WorkflowRun.Lancio; false se è vuoto o non si legge.
func leggiLancio(v string) (runctx.Lancio, bool) {
	if v == "" {
		return runctx.Lancio{}, false
	}
	var ls lancioSalvato
	if json.Unmarshal([]byte(v), &ls) != nil {
		return runctx.Lancio{}, false
	}
	return runctx.Lancio{
		Soggetto:         policy.Soggetto{Tipo: ls.Tipo, Nome: ls.Nome, Ruolo: ls.Ruolo, Team: ls.Team, PerTeam: ls.PerTeam},
		Origine:          ls.Origine,
		Richiedenti:      identita.Decodifica(ls.Richiedenti),
		IngaggioID:       ls.IngaggioID,
		IngaggioVersione: ls.IngaggioVersione,
	}, true
}

// soggettoTrigger è il Soggetto di un run lanciato dal trigger id.
func soggettoTrigger(id uint) policy.Soggetto {
	return policy.Soggetto{Tipo: policy.SoggettoTrigger, Nome: fmt.Sprintf("trigger %d", id)}
}

// lancioDelTrigger è il lancio di un run del trigger t, con l'origine
// data: il soggetto è il trigger, e ne risponde chi l'ha creato
// (Trigger.CreatedBy), che non decide le richieste della policy dei suoi
// run. Un trigger creato prima che lo si salvasse ha un richiedente
// ignoto: le decide chiunque abbia il ruolo.
func lancioDelTrigger(t *model.Trigger, origine string) runctx.Lancio {
	chi := identita.Decodifica(t.CreatedBy)
	if len(chi) == 0 {
		chi = []identita.Identita{{Tipo: identita.Ignoto}}
	}
	return runctx.Lancio{Soggetto: soggettoTrigger(t.ID), Origine: origine, Richiedenti: chi}
}
