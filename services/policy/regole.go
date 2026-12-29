package policy

import (
	"slices"
)

// Le regole hanno la forma di §3.3: a chi si applicano, cosa guardano e con
// quale esito. Le regole ricavate da PLUGIN_SECRET_TEAMS (passo 3 della
// migrazione) danno gli stessi esiti di segreti.AmmessoAlTeam: cambia solo
// che la decisione ha un nome e un motivo da registrare. Dal passo 5 ci
// sono anche le regole scritte dalla console e salvate nel DB
// (services/policystore), che guardano anche gli effetti del plugin e
// l'origine del lancio.

// EnvSegretiTeam è la variabile con i legami segreto-team (in
// plugins/segreti è EnvTeam): voci NOME@team separate da virgola, NOME@*
// per tutti i team.
const EnvSegretiTeam = "PLUGIN_SECRET_TEAMS"

// OrigineEnv è l'Origine delle regole ricavate dalle variabili d'ambiente,
// che la console mostra in sola lettura (§6, passo 5).
const OrigineEnv = "env"

// OrigineDB è l'Origine delle regole scritte dalla console e salvate nel DB:
// il loro ID è "db:<id della riga>".
const OrigineDB = "db"

// Regola è una regola di policy. Si applica a una richiesta quando valgono
// tutte le sue condizioni non vuote: Team e TranneTeam, Segreti, Effetti,
// Origini e Finestre.
type Regola struct {
	// ID è stabile e unico nell'Insieme: è quello che finisce nella
	// Decisione. Per le regole delle variabili è "env:VARIABILE:NOME", per
	// quelle del DB "db:<id>".
	ID string
	// Nome e Descrizione sono quelli che la console mostra; per le regole
	// del DB li scrive l'amministratore, e il motivo di un rifiuto li cita
	// come dati.
	Nome, Descrizione string
	// Team sono i workflow a cui si applica: "*" quelli di qualunque team,
	// altrimenti quelli del team indicato (senza badare alle maiuscole). I
	// workflow comuni (team "") non sono di un team: li scrive un
	// amministratore, e la regola li tocca solo con AncheComuni.
	Team string
	// AncheComuni estende una regola con Team "*" ai workflow comuni. Le
	// regole delle variabili non lo hanno: i workflow comuni restano fuori
	// come prima.
	AncheComuni bool
	// Origine è OrigineEnv per le regole ricavate dalle variabili,
	// OrigineDB per quelle salvate dalla console.
	Origine string
	// Segreti sono i nomi di variabile a cui la regola si applica, con
	// confronto esatto: la regola vale se la richiesta ne usa almeno uno.
	Segreti []string
	// Effetti sono gli effetti del plugin (le stringhe di
	// plugincontract.Effect) a cui la regola si applica: vale se il plugin
	// ne ha almeno uno, con il default prudente di Richiesta.Effetti.
	Effetti []string
	// Origini sono le origini del lancio (Origine*) a cui la regola si
	// applica: vale se Richiesta.Origine è una di queste. Un'origine
	// sconosciuta ("") non ne soddisfa nessuna.
	Origini []string
	// TranneTeam sono i team a cui la regola non si applica, senza badare
	// alle maiuscole; "*" li esclude tutti. Per PLUGIN_SECRET_TEAMS sono i
	// team a cui il segreto è concesso.
	TranneTeam []string
	// Finestre, se non è vuota, limita la regola alle ore in cui
	// Richiesta.Quando cade in almeno una finestra (finestre.go), o con
	// FuoriFinestre in nessuna. Le hanno solo le regole "nega" e
	// "approvazione" (passo 7).
	Finestre []Finestra
	// FuoriFinestre capovolge Finestre: la regola si applica fuori da tutte
	// le finestre, per esempio per negare le scansioni invasive tranne che
	// nella finestra di manutenzione. Senza Finestre non conta.
	FuoriFinestre bool
	// Esito è quello della regola quando si applica.
	Esito Esito
	// Bersagli, in una regola EsitoConsenti, sono gli ambiti autorizzati
	// del team (passo 6, ambiti.go): i bersagli che i suoi nodi net:private
	// possono raggiungere, già letti con OpzioniPerimetro. Le regole
	// "nega" non ne hanno.
	Bersagli []Modello
}

// Insieme è un elenco di regole da valutare insieme, con le modalità del
// controllo dei bersagli per team (ambiti.go). Il valore zero e nil sono un
// insieme vuoto, con il controllo spento ovunque.
type Insieme struct {
	regole []Regola
	// modi sono le modalità per team (in minuscolo); "*" è quella dei team
	// senza una propria. Un team che non c'è, senza "*", è ModalitaOff.
	modi map[string]Modalita
	// modiIgnoti dice che le modalità non si sono potute leggere (le regole
	// del DB non sono mai state caricate): vedi ModalitaNonLette.
	modiIgnoti bool
}

// Nuovo crea un Insieme con le regole date, nell'ordine dato.
func Nuovo(regole ...Regola) *Insieme {
	return &Insieme{regole: slices.Clone(regole)}
}

// GuardaBersagli dice se la decisione può leggere Richiesta.Bersagli: c'è
// almeno una modalità diversa da ModalitaOff. Chi costruisce la richiesta
// può saltare l'estrazione dei bersagli, che sugli ingressi grandi costa,
// quando nessuno li guarda. Le regole "nega" non li leggono.
func (i *Insieme) GuardaBersagli() bool {
	if i == nil {
		return false
	}
	for _, m := range i.modi {
		if m != ModalitaOff {
			return true
		}
	}
	return false
}

// Regole ritorna una copia delle regole dell'insieme.
func (i *Insieme) Regole() []Regola {
	if i == nil {
		return nil
	}
	out := make([]Regola, len(i.regole))
	for k, r := range i.regole {
		r.Segreti = slices.Clone(r.Segreti)
		r.TranneTeam = slices.Clone(r.TranneTeam)
		r.Effetti = slices.Clone(r.Effetti)
		r.Origini = slices.Clone(r.Origini)
		r.Bersagli = slices.Clone(r.Bersagli)
		r.Finestre = slices.Clone(r.Finestre)
		out[k] = r
	}
	return out
}

// HaFinestre dice se almeno una regola dell'insieme ha finestre temporali,
// cioè se la decisione può cambiare con l'ora: la previsione lo dice nel
// motivo.
func (i *Insieme) HaFinestre() bool {
	if i == nil {
		return false
	}
	for k := range i.regole {
		if len(i.regole[k].Finestre) > 0 {
			return true
		}
	}
	return false
}

// Unisci ritorna un Insieme con le regole di tutti gli insiemi dati,
// nell'ordine dato; i nil si saltano. Le regole non si copiano una per una:
// un Insieme non le modifica mai, e chi le legge riceve una copia (Regole).
// Serve a unire le regole delle variabili, rilette a ogni nodo, con quelle
// del DB tenute in memoria, senza rifarle a ogni nodo.
//
// Le modalità sono quelle dell'unico insieme che ne ha (lo store: le
// variabili non ne danno); se ne hanno più d'uno, per lo stesso team vale
// l'ultimo. Basta un insieme con le modalità non lette perché lo sia anche
// l'unione.
func Unisci(insiemi ...*Insieme) *Insieme {
	n := 0
	var modi []map[string]Modalita
	for _, i := range insiemi {
		if i != nil {
			n += len(i.regole)
			if len(i.modi) > 0 {
				modi = append(modi, i.modi)
			}
		}
	}
	out := &Insieme{regole: make([]Regola, 0, n)}
	switch len(modi) {
	case 0:
	case 1:
		// Le modalità non si modificano mai: si condividono come le regole.
		out.modi = modi[0]
	default:
		out.modi = map[string]Modalita{}
		for _, m := range modi {
			for k, v := range m {
				out.modi[k] = v
			}
		}
	}
	for _, i := range insiemi {
		if i != nil {
			out.regole = append(out.regole, i.regole...)
			out.modiIgnoti = out.modiIgnoti || i.modiIgnoti
		}
	}
	return out
}
