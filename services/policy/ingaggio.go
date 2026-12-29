package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// L'Ingaggio (docs/DESIGN-AUDIT-PRODOTTO.md §1) è la proiezione in policy
// (stdlib only) di un model.Engagement attivo: il perimetro (Modelli), le
// finestre e la soglia di intrusività dentro cui un run legato può agire. Lo
// store (services/engagementstore) lo costruisce dalle stringhe del model e
// lo porta nella Richiesta (Richiesta.Ingaggio); il nuovo stadio di Decidi
// (decidiIngaggio) lo valuta riusando i primitivi esistenti
// (nell/Corrisponde/CorrispondeRete per lo scope, DentroUna per le finestre,
// IntrusivitaDaEffetti per la soglia): non reinventa il matching di host né
// risolve il DNS.

// PrefissoRegolaIngaggio apre la Regola delle decisioni dello stadio
// dell'ingaggio: "ingaggio:<ID>".
const PrefissoRegolaIngaggio = "ingaggio:"

// SeparatoreFinestre separa le finestre nel testo di model.Engagement.Finestre
// (come PolicyRule.Windows): una finestra ha virgole fra i giorni.
const SeparatoreFinestre = ";"

// Ingaggio è un ingaggio/perimetro già analizzato, pronto per lo stadio di
// Decidi. È immutabile: Decidi non lo modifica mai.
type Ingaggio struct {
	// ID e Versione identificano l'ingaggio e la sua revisione: entrano nel
	// motivo e, a monte, nell'improntaPolicy dell'approvazione del nodo
	// (§2.4), così un ingaggio cambiato dopo l'approvazione la invalida.
	ID       uint
	Versione uint
	// Nome è quello che la console mostra; il motivo lo cita come dato.
	Nome string
	// Descrizione è il testo libero dell'ingaggio: non entra in nessuna
	// decisione (lo stadio decidiIngaggio la ignora), ma arricchisce la memoria
	// che il planner ReWOO dà al modello come DATO NON FIDATO, fra delimitatori.
	Descrizione string
	// Modelli è il perimetro, già letto con OpzioniPerimetro (rigoroso,
	// niente DNS, niente reti troppo ampie o link-local/metadata).
	Modelli []Modello
	// Finestre sono le finestre in cui l'ingaggio fa partire i run senza
	// approvazione; vuota, l'ingaggio vale a ogni ora.
	Finestre []Finestra
	// Livello è la soglia di intrusività (passivo o attivo-non-distruttivo):
	// un nodo più intrusivo serve un'approvazione.
	Livello Intrusivita
}

// regolaID è la Regola delle decisioni dell'ingaggio.
func (ig *Ingaggio) regolaID() string {
	return fmt.Sprintf("%s%d", PrefissoRegolaIngaggio, ig.ID)
}

// ParseModelliIngaggio legge il perimetro di un ingaggio
// (model.Engagement.Targets): voci separate da virgola, lette con
// OpzioniPerimetro. Le voci vuote si saltano; un errore dice quale voce non
// va, senza prefisso.
func ParseModelliIngaggio(targets string) ([]Modello, error) {
	var out []Modello
	for _, v := range strings.Split(targets, ",") {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		m, err := ParseModello(v, OpzioniPerimetro)
		if err != nil {
			return nil, fmt.Errorf("target %q: %w", v, err)
		}
		out = append(out, m)
	}
	return out, nil
}

// ParseFinestreIngaggio legge le finestre di un ingaggio
// (model.Engagement.Finestre): voci separate da ";", lette con ParseFinestra
// (fuso IANA obbligatorio). Le voci vuote si saltano.
func ParseFinestreIngaggio(finestre string) ([]Finestra, error) {
	var out []Finestra
	for _, v := range strings.Split(finestre, SeparatoreFinestre) {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		f, err := ParseFinestra(v)
		if err != nil {
			return nil, fmt.Errorf("finestra %q: %w", v, err)
		}
		out = append(out, f)
	}
	return out, nil
}

// decidiIngaggio è lo stadio deterministico dell'ingaggio in Decidi, sulla
// sola Richiesta (non guarda le regole dell'Insieme). false se la richiesta
// non è legata a un ingaggio (Richiesta.Ingaggio nil): così, senza ingaggio,
// Decidi si comporta identico a prima.
//
// L'ingaggio impone sempre il suo perimetro in modalità applica (l'uscita dal
// perimetro è impedita da policy.Decidi, §2.2: l'offensivo è forzato ad
// applica a prescindere dalla modalità del team). L'ordine degli esiti:
//
//   - fuori-perimetro (un bersaglio dichiarato non è nei Modelli, o l'ingresso
//     è incompleto/ambiguo e non si può dire dentro, come il controllo dei
//     bersagli) ⇒ EsitoNega;
//   - fuori-finestra ⇒ EsitoApprovazione (una persona può approvare un run
//     fuori dall'orario concordato; lo scope resta imposto);
//   - intrusività del nodo oltre la soglia dell'ingaggio ⇒ EsitoApprovazione;
//   - altrimenti ⇒ EsitoConsenti.
//
// Nega non porta ambiti; gli altri esiti portano il perimetro dell'ingaggio
// come Netguard (applica). È puro rispetto alla Richiesta (bersagli già
// ordinati da NormalizzaBersagli, finestre a Quando, intrusività dagli
// effetti): stessa Richiesta ⇒ stesso esito a prescindere dall'ordine.
func decidiIngaggio(r Richiesta) (Decisione, bool) {
	ig := r.Ingaggio
	if ig == nil {
		return Decisione{}, false
	}
	regola := ig.regolaID()
	ng := &AmbitiNetguard{Modalita: ModalitaApplica, Voci: vociDi(ig.Modelli)}

	// 1. Perimetro. Un ingresso incompleto o ambiguo non si può dire dentro
	//    (come decidiBersagli): si nega, per non aggirarlo con ingressi
	//    enormi/ambigui.
	var fuori []string
	for _, b := range r.Bersagli {
		if !nell(ig.Modelli, b) {
			fuori = append(fuori, b)
		}
	}
	if len(fuori) > 0 || r.BersagliIncompleti || len(r.BersagliAmbigui) > 0 {
		return Decisione{Esito: EsitoNega, Regola: regola, Motivo: ig.motivoFuori(fuori, r)}, true
	}

	// 2. Finestra. Fuori dalle finestre serve un'approvazione.
	if len(ig.Finestre) > 0 {
		quando := r.Quando
		if quando.IsZero() {
			quando = time.Now()
		}
		if _, dentro := DentroUna(ig.Finestre, quando); !dentro {
			m := fmt.Sprintf("l'ingaggio %q (#%d) chiede un'approvazione: il run è fuori dalle sue finestre %s", ig.Nome, ig.ID, testoFinestre(ig.Finestre))
			return Decisione{Esito: EsitoApprovazione, Regola: regola, Motivo: m, Netguard: ng}, true
		}
	}

	// 3. Intrusività. Un nodo oltre la soglia dell'ingaggio serve
	//    un'approvazione.
	if r.intrusivitaRichiesta().Supera(ig.Livello) {
		m := fmt.Sprintf("l'ingaggio %q (#%d) chiede un'approvazione: l'intrusività del nodo (%s) supera la soglia dell'ingaggio (%s)", ig.Nome, ig.ID, r.intrusivitaRichiesta(), ig.Livello)
		return Decisione{Esito: EsitoApprovazione, Regola: regola, Motivo: m, Netguard: ng}, true
	}

	m := fmt.Sprintf("il nodo è nel perimetro, nelle finestre e sotto la soglia di intrusività dell'ingaggio %q (#%d)", ig.Nome, ig.ID)
	return Decisione{Esito: EsitoConsenti, Regola: regola, Motivo: m, Netguard: ng}, true
}

// motivoFuori spiega perché il run è fuori dal perimetro dell'ingaggio,
// elencando al massimo maxNelMotivo bersagli; poi i valori ambigui e, se la
// raccolta è incompleta, quanti bersagli sono oltre il tetto. Cita il nome
// dell'ingaggio come dato.
func (ig *Ingaggio) motivoFuori(fuori []string, r Richiesta) string {
	var parti []string
	if len(fuori) > 0 {
		f := slices.Clone(fuori)
		slices.Sort(f)
		elenco := elencoBreve(f)
		if len(f) == 1 {
			parti = append(parti, fmt.Sprintf("il bersaglio %s non è nel perimetro dell'ingaggio %q (#%d)", elenco, ig.Nome, ig.ID))
		} else {
			parti = append(parti, fmt.Sprintf("i bersagli %s non sono nel perimetro dell'ingaggio %q (#%d)", elenco, ig.Nome, ig.ID))
		}
	}
	if len(r.BersagliAmbigui) > 0 {
		parti = append(parti, "valori che non indicano in modo univoco un host, un indirizzo o una rete (si scrivono come host, host:porta, IP, rete CIDR o URL senza credenziali): "+elencoBreve(r.BersagliAmbigui))
	}
	if r.BersagliIncompleti {
		parti = append(parti, fmt.Sprintf("troppi bersagli per verificarli tutti (oltre %d): dividi l'ingresso", MaxBersagli))
	}
	return strings.Join(parti, "; ")
}
