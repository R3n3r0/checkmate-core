// Package accesso dice quali workflow e asset vede chi fa una richiesta.
//
// Con i team (OIDC_TEAM_GROUP_PREFIX, services/auth) una persona entrata con
// SSO che non è admin lavora per team: vede e gestisce i workflow e gli
// asset dei suoi team, vede e lancia quelli comuni (senza team) ma non li
// modifica, e non vede quelli degli altri team né ciò che ne deriva (run,
// trigger, finding, approvazioni). Admin, token API e console senza
// autenticazione vedono tutto, come prima dei team.
//
// Sta in un package a sé perché lo usano middleware, controller e servizi,
// e nessuno di loro deve importare gli altri.
package accesso

import (
	"regexp"
	"slices"
	"strings"
	"sync"

	"gorm.io/gorm"
)

// MaxTeam sono i team che una persona può avere: oltre si tengono i primi
// in ordine alfabetico.
const MaxTeam = 50

// nomeTeam è la forma di un nome di team: minuscole, cifre, - e _.
var nomeTeam = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// NomeValido dice se t è un nome di team ammesso.
func NomeValido(t string) bool { return nomeTeam.MatchString(t) }

// Normalizza porta un nome di team nella forma salvata (minuscolo, senza
// spazi ai lati); "" se non è un nome valido.
func Normalizza(t string) string {
	t = strings.ToLower(strings.TrimSpace(t))
	if !NomeValido(t) {
		return ""
	}
	return t
}

// Accesso è il perimetro di una richiesta.
type Accesso struct {
	// Tutto: nessun limite di team.
	Tutto bool
	// Team sono i team della persona, se non Tutto. Vuoto: vede solo ciò
	// che è comune.
	Team []string
}

// Pieno è l'accesso senza limiti.
var Pieno = Accesso{Tutto: true}

// PerTeam è l'accesso di chi lavora per i team dati.
func PerTeam(team []string) Accesso {
	t := slices.Clone(team)
	slices.Sort(t)
	return Accesso{Team: slices.Compact(t)}
}

// Vede dice se l'accesso vede una risorsa del team dato ("" = comune).
func (a Accesso) Vede(team string) bool {
	return a.Tutto || team == "" || slices.Contains(a.Team, team)
}

// Gestisce dice se l'accesso può modificare o cancellare una risorsa del
// team dato: le comuni le gestisce solo chi vede tutto.
func (a Accesso) Gestisce(team string) bool {
	return a.Tutto || (team != "" && slices.Contains(a.Team, team))
}

// TeamDiDefault è il team da dare a una risorsa nuova quando la richiesta
// non lo dice: l'unico team della persona, altrimenti nessuno (chi vede
// tutto crea risorse comuni; chi ha più team deve scegliere).
func (a Accesso) TeamDiDefault() string {
	if !a.Tutto && len(a.Team) == 1 {
		return a.Team[0]
	}
	return ""
}

// Visibili sono i team da cui l'accesso legge, compreso "" (comune); nil se
// vede tutto.
func (a Accesso) Visibili() []string {
	if a.Tutto {
		return nil
	}
	return append([]string{""}, a.Team...)
}

// Gestiti sono i team in cui l'accesso può modificare, cioè i suoi team, mai
// il comune (""): il perimetro delle scritture in blocco. nil se gestisce
// tutto. Senza team è una lista vuota: non si modifica nulla.
func (a Accesso) Gestiti() []string {
	if a.Tutto {
		return nil
	}
	return slices.Clone(a.Team)
}

// nodiDiPartenza sono i nodi che leggono i dati di tutti finché l'avvio
// non imposta l'elenco dal registry (ImpostaNodiDiTutti): i nodi integrati
// che lo fanno oggi. È il valore prudente per un processo che non ha ancora
// caricato i plugin, o per un test che non passa dall'avvio. In ordine,
// come lo tiene ImpostaNodiDiTutti.
var nodiDiPartenza = []string{
	"asset-meta-sync@builtin",
	"evidence-pack@builtin",
	"exposure-graph@builtin",
	"findings-report@builtin",
	"sla-breaches@builtin",
}

var (
	nodiMu    sync.RWMutex
	nodiTutti = slices.Clone(nodiDiPartenza)
)

// NodiDiTutti sono gli ID dei plugin che leggono i dati di altri workflow
// (finding, run, inventario, relazioni, asset): quelli il cui manifest
// dichiara plugincontract.EffectReadsAllData. In un workflow comune
// girano con il perimetro pieno: chi lavora per team non li lancia, e non
// vede i run né le approvazioni dei workflow comuni che li contengono,
// perché il loro output porta i dati di tutti i team.
//
// L'elenco lo imposta l'avvio dal registry (services/startup), e lo
// aggiorna a ogni installazione o rimozione di un plugin; prima vale
// nodiDiPartenza. Il risultato è una copia, ordinata.
func NodiDiTutti() []string {
	nodiMu.RLock()
	defer nodiMu.RUnlock()
	return slices.Clone(nodiTutti)
}

// ImpostaNodiDiTutti sostituisce l'elenco di NodiDiTutti con ids (gli ID
// dei plugin del registry che dichiarano reads:all-data). Doppioni e ID
// vuoti si tolgono.
func ImpostaNodiDiTutti(ids []string) {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id != "" {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	nodiMu.Lock()
	nodiTutti = out
	nodiMu.Unlock()
}

// ComuniConDatiDiTutti è la sottoquery (sugli ID dei workflow) dei
// workflow comuni con un nodo di NodiDiTutti, per le query su tabelle con
// workflow_id. L'elenco si legge quando si costruisce la sottoquery.
func ComuniConDatiDiTutti(db *gorm.DB) *gorm.DB {
	return db.Table("nodes").Select("nodes.workflow_id").
		Joins("JOIN workflows ON workflows.id = nodes.workflow_id").
		Where("workflows.team = ? AND nodes.plugin_id IN ? AND nodes.deleted_at IS NULL", "", NodiDiTutti())
}
