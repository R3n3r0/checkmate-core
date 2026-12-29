package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// scatto è ciò che ha fatto applicare una regola, per il motivo: il segreto,
// l'effetto e l'origine della richiesta che la regola guarda, e la finestra
// in cui cade l'ora (con FuoriFinestre, l'elenco di quelle in cui non
// cade); "" per le condizioni che la regola non ha.
type scatto struct {
	segreto, effetto, origine, finestra string
}

// siApplica dice se la regola vale per la richiesta e per quale segreto,
// effetto e origine. Il segreto è il primo in ordine di nome fra quelli che
// la richiesta usa, lo stesso che segreti.AmmessoAlTeam riporterebbe
// scorrendo l'elenco ordinato di NomiNellaConfig; l'effetto è il primo
// della regola che il plugin ha, nell'ordine della regola.
func (reg *Regola) siApplica(r Richiesta) (scatto, bool) {
	team := r.WorkflowTeam
	switch {
	case team == "":
		// Un workflow comune non è di nessun team: lo tocca solo una regola
		// per tutti che lo chiede, e nessun TranneTeam lo esclude tranne "*".
		if !reg.AncheComuni || reg.Team != "*" || slices.Contains(reg.TranneTeam, "*") {
			return scatto{}, false
		}
	case reg.Team != "*" && !strings.EqualFold(reg.Team, team):
		return scatto{}, false
	default:
		for _, t := range reg.TranneTeam {
			if t == "*" || strings.EqualFold(t, team) {
				return scatto{}, false
			}
		}
	}
	var s scatto
	if len(reg.Segreti) > 0 {
		ok := false
		for _, n := range r.Segreti {
			if slices.Contains(reg.Segreti, n) && (!ok || n < s.segreto) {
				s.segreto, ok = n, true
			}
		}
		if !ok {
			return scatto{}, false
		}
	}
	if len(reg.Effetti) > 0 {
		k := slices.IndexFunc(reg.Effetti, func(e string) bool { return slices.Contains(r.Effetti, e) })
		if k < 0 {
			return scatto{}, false
		}
		s.effetto = reg.Effetti[k]
	}
	if len(reg.Origini) > 0 {
		if r.Origine == "" || !slices.Contains(reg.Origini, r.Origine) {
			return scatto{}, false
		}
		s.origine = r.Origine
	}
	if len(reg.Finestre) > 0 {
		ora := r.Quando
		if ora.IsZero() {
			ora = time.Now()
		}
		f, dentro := DentroUna(reg.Finestre, ora)
		if dentro == reg.FuoriFinestre {
			return scatto{}, false
		}
		if dentro {
			s.finestra = "finestra " + f.String()
		} else {
			s.finestra = "fuori dalle finestre " + testoFinestre(reg.Finestre)
		}
	}
	return s, true
}

// motivo spiega perché la regola ha negato la richiesta (o, per una regola
// "approvazione", perché chiede un'approvazione). Per
// PLUGIN_SECRET_TEAMS è lo stesso testo dell'errore di
// segreti.AmmessoAlTeam. Contiene il nome del segreto, che è nella lista
// dell'operatore, mai il suo valore.
//
// Per una regola del DB il testo lo compone l'host: il nome e la
// descrizione dell'amministratore sono citati come dati, dopo la parte fissa
// che dice cosa si nega, e non cambiano la decisione. Chi passa il motivo a
// un modello (l'agente) lo mette fra i delimitatori dei dati non fidati.
// Con le finestre, dopo la parte fissa c'è "(finestra <testo>)", o "(fuori
// dalle finestre <testi>)", nel testo canonico di Finestra.String. Le
// regole delle variabili non hanno finestre.
func (reg *Regola) motivo(r Richiesta, s scatto) string {
	switch {
	case reg.Origine == OrigineDB:
		var cosa string
		switch {
		case s.effetto != "":
			cosa = fmt.Sprintf("l'effetto %s", s.effetto)
		case s.segreto != "":
			cosa = fmt.Sprintf("la variabile %s", s.segreto)
		case s.origine != "":
			cosa = fmt.Sprintf("l'origine %s", s.origine)
		default:
			cosa = "il nodo"
		}
		verbo := "nega"
		if reg.Esito == EsitoApprovazione {
			verbo = "chiede un'approvazione per"
		}
		m := fmt.Sprintf("la regola %q %s %s", reg.Nome, verbo, cosa)
		if s.finestra != "" {
			m += " (" + s.finestra + ")"
		}
		if reg.Descrizione != "" {
			m += ": " + reg.Descrizione
		}
		return m
	case reg.Esito == EsitoApprovazione:
		m := fmt.Sprintf("la regola %s chiede un'approvazione per il nodo nei workflow del team %q", reg.ID, r.WorkflowTeam)
		if s.finestra != "" {
			m += " (" + s.finestra + ")"
		}
		return m
	case len(reg.Segreti) == 0:
		m := fmt.Sprintf("la regola %s nega il nodo ai workflow del team %q", reg.ID, r.WorkflowTeam)
		if s.finestra != "" {
			m += " (" + s.finestra + ")"
		}
		return m
	case reg.Origine == OrigineEnv && strings.HasPrefix(reg.ID, "env:"+EnvSegretiTeam+":"):
		return fmt.Sprintf("la variabile %s non e' concessa al team %q: l'amministratore deve aggiungere %s@%s a %s", s.segreto, r.WorkflowTeam, s.segreto, r.WorkflowTeam, EnvSegretiTeam)
	default:
		return fmt.Sprintf("la variabile %s non e' concessa al team %q dalla regola %s", s.segreto, r.WorkflowTeam, reg.ID)
	}
}
