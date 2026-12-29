package policy

import (
	"fmt"
	"slices"
)

// L'intrusività (docs/DESIGN-AUDIT-PRODOTTO.md §1.5) misura quanto un'azione
// disturba o lascia tracce sul bersaglio. Non esiste come campo del plugin:
// si definisce in termini degli Effects noti del manifest (le stringhe di
// plugincontract.Effect; il package non importa plugincontract, che lo
// importano i plugin), e si deriva dagli effetti del nodo con
// IntrusivitaDaEffetti.
//
// Un ingaggio dichiara la sua soglia (Intrusivita, "passivo" o
// "attivo-non-distruttivo"); un nodo più intrusivo della soglia serve
// un'approvazione (stadio dell'ingaggio in Decidi). Una mappatura errata è
// un rischio di auto-exploitation: la soglia va sotto test deterministico.

// Intrusivita è un livello di intrusività. I livelli sono ordinati per
// severità crescente (ordineIntrusivita).
type Intrusivita string

const (
	// IntrusivitaPassivo: sola lettura/enumerazione, nessun effetto
	// "intrusive". Il livello più basso.
	IntrusivitaPassivo Intrusivita = "passivo"
	// IntrusivitaAttivo: net:private/net:public con l'effetto "intrusive"
	// (probe di injection, login, enumerazione attiva). È il tetto massimo
	// che un ingaggio può dichiarare (guardrail non distruttivo).
	IntrusivitaAttivo Intrusivita = "attivo-non-distruttivo"
	// IntrusivitaDistruttivo è l'intrusività derivata di un nodo con effetto
	// "writes:external": crea o modifica qualcosa fuori dall'host. NON è mai
	// un livello d'ingaggio (ParseLivelloIngaggio lo rifiuta); come
	// intrusività richiesta di un nodo supera qualunque soglia, quindi serve
	// sempre un'approvazione.
	IntrusivitaDistruttivo Intrusivita = "distruttivo"
)

// effetti noti che contano per l'intrusività (stringhe di
// plugincontract.Effect). EffettoRetePrivata ("net:private") sta in ambiti.go.
const (
	effettoIntrusive      = "intrusive"
	effettoWritesExternal = "writes:external"
)

// ordineIntrusivita ordina i livelli per severità: un livello con numero
// maggiore è più intrusivo.
var ordineIntrusivita = map[Intrusivita]int{
	IntrusivitaPassivo:     0,
	IntrusivitaAttivo:      1,
	IntrusivitaDistruttivo: 2,
}

// LivelliIngaggio sono i livelli che un ingaggio può dichiarare, nell'ordine
// in cui si mostrano (il distruttivo non c'è: è il guardrail non distruttivo).
var LivelliIngaggio = []Intrusivita{IntrusivitaPassivo, IntrusivitaAttivo}

// IntrusivitaDaEffetti deriva l'intrusività richiesta da un nodo dagli effetti
// del suo manifest (già con il default prudente di Richiesta.Effetti):
//
//   - "writes:external" ⇒ distruttivo (sopra il tetto del prodotto);
//   - "intrusive" ⇒ attivo-non-distruttivo;
//   - altrimenti ⇒ passivo (net:private/net:public senza "intrusive" è
//     lettura/enumerazione).
//
// Prende il più severo quando ne valgono più d'uno, così l'ordine degli
// effetti non cambia il risultato (determinismo).
func IntrusivitaDaEffetti(effetti []string) Intrusivita {
	liv := IntrusivitaPassivo
	if slices.Contains(effetti, effettoIntrusive) {
		liv = IntrusivitaAttivo
	}
	if slices.Contains(effetti, effettoWritesExternal) {
		liv = IntrusivitaDistruttivo
	}
	return liv
}

// Supera dice se l'intrusività a è più severa di b (a va oltre la soglia b):
// un nodo con intrusività a, dentro un ingaggio con soglia b, serve
// un'approvazione. Un livello sconosciuto vale come il più severo
// (distruttivo), così una soglia malformata non abbassa il controllo.
func (a Intrusivita) Supera(b Intrusivita) bool {
	return rango(a) > rango(b)
}

// rango è l'ordine di un livello; un livello sconosciuto vale come il più
// severo (non abbassa mai il controllo).
func rango(l Intrusivita) int {
	if n, ok := ordineIntrusivita[l]; ok {
		return n
	}
	return ordineIntrusivita[IntrusivitaDistruttivo]
}

// ParseLivelloIngaggio legge il livello di intrusività di un ingaggio
// (model.Engagement.Livello). Ammette solo "passivo" e
// "attivo-non-distruttivo": il distruttivo (writes:external) non è mai un
// livello d'ingaggio, e un livello sconosciuto è un errore di configurazione.
func ParseLivelloIngaggio(s string) (Intrusivita, error) {
	liv := Intrusivita(s)
	if slices.Contains(LivelliIngaggio, liv) {
		return liv, nil
	}
	return "", fmt.Errorf("livello di intrusività %q non valido: atteso %q o %q", s, IntrusivitaPassivo, IntrusivitaAttivo)
}
