package policy

import (
	"fmt"
	"slices"
	"strings"
)

// Gli ambiti autorizzati (docs/DESIGN-POLICY.md §6, passo 6, caso 28) sono
// i bersagli che i nodi di un team possono raggiungere: regole
// EsitoConsenti con Bersagli, del team o di "*" (tutta l'azienda). Il
// controllo si accende per team con una modalità:
//
//   - off: non si controlla nulla, come prima (compatibilità);
//   - registra: si controlla, ma un nodo fuori ambito parte lo stesso, e la
//     decisione lo dice (Decisione.SoloRegistra);
//   - applica: un nodo fuori ambito non parte.
//
// Il controllo vale solo per i plugin net:private: per la semantica del
// passo 2 sono quelli che si collegano a host scelti dalla config o dagli
// ingressi. Un plugin solo net:public parla con API a host fisso, e i suoi
// campi "host" sono etichette (il dominio da cercare in un servizio di
// terzi), non destinazioni.
//
// I workflow comuni (team "") li scrive un amministratore. Lanciati da un
// amministratore, da un token senza team o da un trigger restano fuori dal
// controllo; lanciati da chi lavora per team (una persona o un'apikey con
// Soggetto.PerTeam) si controllano con gli ambiti dei team di chi lancia,
// uniti a quelli di "*", e con la modalità più severa fra le loro: chi
// lavora per team non esce dai suoi ambiti scegliendo un workflow comune e
// dandogli i parametri. La regola è "bersagli:lancio:<team1,team2>".
//
// È un controllo preventivo sui bersagli dichiarati nella config e negli
// ingressi, sul testo e senza DNS come il perimetro dell'agente: non vede le
// connessioni che il plugin decide da sé (redirect, link seguiti, host
// scoperti durante la scansione). Quelle le ferma netguard (passo 6b): una
// decisione che consente con il controllo acceso porta gli ambiti
// (Decisione.Netguard), che l'host passa all'esecuzione. Un plugin che fa
// rete anche fuori da netguard (Richiesta.ReteFuoriDaNetguard) in applica
// parte solo con un controllo preventivo pulito; uno che non può ricevere
// gli ambiti (Richiesta.SenzaAmbiti) in applica non parte. La regola di
// entrambi è RegolaFuoriDaNetguard.

// Modalita è la modalità del controllo dei bersagli per un team.
type Modalita string

const (
	ModalitaOff      Modalita = "off"
	ModalitaRegistra Modalita = "registra"
	ModalitaApplica  Modalita = "applica"
)

// ModalitaNote sono le modalità, nell'ordine in cui si mostrano.
var ModalitaNote = []Modalita{ModalitaOff, ModalitaRegistra, ModalitaApplica}

// EffettoRetePrivata è l'effetto (plugincontract.EffectNetPrivate) dei nodi
// a cui si controllano i bersagli.
const EffettoRetePrivata = "net:private"

// PrefissoRegolaBersagli apre la Regola delle decisioni del controllo dei
// bersagli: "bersagli:<team>", o "bersagli:lancio:<team1,team2>" per un
// workflow comune lanciato da chi lavora per team.
const PrefissoRegolaBersagli = "bersagli:"

// prefissoLancio segue PrefissoRegolaBersagli nella regola di un workflow
// comune lanciato da chi lavora per team.
const prefissoLancio = "lancio:"

// RegolaFuoriDaNetguard è la regola che nega in "applica" un nodo che fa
// rete fuori da netguard (Richiesta.ReteFuoriDaNetguard) con un controllo
// preventivo non pulito, o che non può ricevere gli ambiti
// (Richiesta.SenzaAmbiti).
const RegolaFuoriDaNetguard = PrefissoRegolaBersagli + "fuori-da-netguard"

// maxNelMotivo è quanti bersagli fuori ambito il motivo elenca.
const maxNelMotivo = 5

// ConModalita ritorna un Insieme con le regole di i e le modalità date
// (team in minuscolo, "*" per il default), che non si copiano: chi le passa
// non le modifica più.
func (i *Insieme) ConModalita(modi map[string]Modalita) *Insieme {
	out := &Insieme{modi: modi}
	if i != nil {
		out.regole, out.modiIgnoti = i.regole, i.modiIgnoti
	}
	return out
}

// ModalitaNonLette è un Insieme senza regole che dice che le modalità non
// si sono potute leggere: lo store lo unisce alle variabili finché le regole
// del DB non si caricano. Una richiesta che il controllo guarderebbe
// (net:private, workflow di un team) parte, con SoloRegistra e un motivo
// che lo dice: non si sa quali team sono in off, e negarla fermerebbe anche
// quelli (la scelta è in DESIGN-POLICY.md §9).
func ModalitaNonLette() *Insieme { return &Insieme{modiIgnoti: true} }

// Modalita ritorna la modalità del team: la sua, o quella di "*", o
// ModalitaOff.
func (i *Insieme) Modalita(team string) Modalita {
	if i == nil {
		return ModalitaOff
	}
	if m, ok := i.modi[strings.ToLower(team)]; ok {
		return m
	}
	if m, ok := i.modi["*"]; ok {
		return m
	}
	return ModalitaOff
}

// ambitiDei ritorna i Bersagli delle regole consenti dei team e di "*".
func (i *Insieme) ambitiDei(team []string) []Modello {
	var out []Modello
	for k := range i.regole {
		reg := &i.regole[k]
		if reg.Esito != EsitoConsenti {
			continue
		}
		if reg.Team == "*" || slices.ContainsFunc(team, func(t string) bool { return strings.EqualFold(reg.Team, t) }) {
			out = append(out, reg.Bersagli...)
		}
	}
	return out
}

// severita ordina le modalità: la più alta è la più severa.
var severita = map[Modalita]int{ModalitaOff: 0, ModalitaRegistra: 1, ModalitaApplica: 2}

// controllati sono i team di cui il controllo dei bersagli usa ambiti e
// modalità per la richiesta, e come si chiamano nella regola e nel motivo.
type controllati struct {
	team   []string
	regola string
	// chi e senza sono i pezzi del motivo: "del team "T"" e ", che non ne
	// ha" (gli ambiti mancano).
	chi, senza string
}

// teamDelControllo dice di quali team guardare ambiti e modalità: quello
// del workflow; per un workflow comune lanciato da una persona o da
// un'apikey che lavora per team, i team di chi lancia (Soggetto.Team,
// separati da virgole), in minuscolo, senza doppioni e in ordine. Senza
// team resta "*". false se il controllo non si applica: un workflow comune
// lanciato da un amministratore, da un token senza team, da un trigger o da
// un soggetto sconosciuto.
func teamDelControllo(r Richiesta) (controllati, bool) {
	if r.WorkflowTeam != "" {
		return controllati{team: []string{r.WorkflowTeam}, regola: PrefissoRegolaBersagli + r.WorkflowTeam,
			chi: fmt.Sprintf("del team %q", r.WorkflowTeam), senza: ", che non ne ha"}, true
	}
	s := r.Soggetto
	if !s.PerTeam || s.Tipo != SoggettoPersona && s.Tipo != SoggettoAPIKey {
		return controllati{}, false
	}
	var team []string
	for _, t := range strings.Split(s.Team, ",") {
		if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
			team = append(team, t)
		}
	}
	slices.Sort(team)
	team = slices.Compact(team)
	elenco := strings.Join(team, ",")
	chi := fmt.Sprintf("dei team di chi lancia il workflow comune (%s)", elenco)
	if len(team) == 0 {
		chi = "di tutta l'azienda (chi lancia il workflow comune lavora per team, ma senza team)"
	}
	return controllati{team: team, regola: PrefissoRegolaBersagli + prefissoLancio + elenco, chi: chi, senza: ", che non ne hanno"}, true
}

// modalitaDei è la modalità più severa fra quelle dei team (Modalita); senza
// team, quella di "*".
func (i *Insieme) modalitaDei(team []string) Modalita {
	if len(team) == 0 {
		return i.Modalita("*")
	}
	modo := ModalitaOff
	for _, t := range team {
		m := i.Modalita(t)
		if _, nota := severita[m]; !nota {
			// Una modalità sconosciuta vale applica: lo store non ne passa
			// (le legge come registra), chi costruisce l'Insieme a mano sì.
			m = ModalitaApplica
		}
		if severita[m] > severita[modo] {
			modo = m
		}
	}
	return modo
}
