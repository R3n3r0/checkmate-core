package policy

import (
	"time"
)

// Una decisione risponde a una domanda sola: questo nodo, lanciato da
// questo soggetto, con questi effetti, bersagli e segreti, può partire?
// Il modello è quello di docs/DESIGN-POLICY.md §3. Gli effetti sono le
// stringhe di plugincontract.Effect ("net:public", "secrets"...): il
// package non importa plugincontract, perché lo importano i plugin.

// Esito è il risultato di una decisione.
type Esito string

const (
	// EsitoConsenti: il nodo parte.
	EsitoConsenti Esito = "consenti"
	// EsitoNega: il nodo non parte. Vince su ogni altro esito.
	EsitoNega Esito = "nega"
	// EsitoApprovazione: il nodo aspetta un'approvazione (passo 7): il
	// flow apre una richiesta in services/approvals e il run va in
	// attesa; l'agente, che non può sospendere un turno, la tratta come
	// una negazione. Perde solo contro EsitoNega.
	EsitoApprovazione Esito = "approvazione"
)

// Tipi di soggetto. "" è un soggetto sconosciuto (un run lanciato da un
// punto che non lo dice ancora).
const (
	SoggettoPersona = "persona"
	SoggettoToken   = "token"
	SoggettoAPIKey  = "apikey"
	SoggettoTrigger = "trigger"
	SoggettoAgente  = "agente"
	SoggettoRunner  = "runner"
)

// Origini di un run. "" è un'origine sconosciuta.
const (
	OrigineManuale      = "manuale"
	OrigineCron         = "cron"
	OrigineAssetTrigger = "asset-trigger"
	OrigineAPI          = "api"
	OrigineAgente       = "agente"
	// OriginePlanner è l'origine delle decisioni del planner ReWOO
	// (services/agent, planner@builtin): quando il planner chiede alla policy
	// cosa deciderebbe su un task del piano, la richiesta porta questa origine,
	// così una regola può trattare ciò che decompone un modello diversamente da
	// un lancio manuale o dalle chiamate dell'agente (come OrigineAgente per il
	// worker ReAct). Vedi docs/DESIGN-AUDIT-PRODOTTO.md §5.4.
	OriginePlanner = "planner"
)

// Soggetto è chi ha lanciato il run.
type Soggetto struct {
	// Tipo è uno dei Soggetto*, o "".
	Tipo string
	// Nome identifica il soggetto (utente, nome del token, ID del
	// trigger): serve al registro, non alle regole.
	Nome string
	// Ruolo è il ruolo globale del soggetto.
	Ruolo string
	// Team è il team del soggetto, "" se non ne ha uno.
	Team string
	// PerTeam dice se il soggetto vede solo i dati del suo team.
	PerTeam bool
}

// Richiesta è quello che Decidi guarda di un nodo prima che parta.
type Richiesta struct {
	Soggetto Soggetto
	// WorkflowID e WorkflowTeam sono il workflow del run; WorkflowTeam ""
	// è un workflow comune, che scrive un amministratore.
	WorkflowID   uint
	WorkflowTeam string
	// NodoID e PluginID sono il nodo da lanciare.
	NodoID   uint
	PluginID string
	// Effetti sono quelli del manifest, già con il default prudente
	// (net:public, net:private, intrusive) se il plugin non li dichiara.
	Effetti []string
	// Bersagli sono gli host della config e degli ingressi, già passati da
	// NormalizzaBersagli: nomi, indirizzi e reti CIDR.
	Bersagli []string
	// BersagliIncompleti dice che chi ha costruito la richiesta non ha
	// potuto raccogliere tutti i bersagli: più di MaxBersagli, o una visita
	// della config o degli ingressi fermata dai suoi limiti. Dove i bersagli
	// si controllano (ambiti.go) una richiesta incompleta non si può dire
	// dentro gli ambiti.
	BersagliIncompleti bool
	// BersagliAmbigui sono i valori dei campi bersaglio che BersaglioDi non
	// riduce in modo univoco a un host, un indirizzo o una rete, già
	// descritti per il motivo (il valore fra virgolette e il campo), al
	// massimo MaxAmbigui: oltre, chi costruisce la richiesta la segna anche
	// BersagliIncompleti. Come per BersagliIncompleti, una richiesta con
	// valori ambigui non si può dire dentro gli ambiti.
	BersagliAmbigui []string
	// Segreti sono i nomi delle variabili indicate nei campi *_env della
	// config (segreti.NomiNellaConfig), mai i loro valori.
	Segreti []string
	// Quando è il momento della decisione.
	Quando time.Time
	// Origine è uno degli Origine*, o "".
	Origine string
	// ReteFuoriDaNetguard dice che il plugin fa rete anche fuori da
	// netguard (plugincontract.Manifest.RawNetwork): gli ambiti passati
	// all'esecuzione non valgono per quelle connessioni, e in "applica" il
	// nodo parte solo se il controllo preventivo è pulito (ambiti.go).
	ReteFuoriDaNetguard bool
	// SenzaAmbiti dice che il plugin non può ricevere gli ambiti
	// dell'esecuzione (un .so, che gira nel processo dell'host, un SDK
	// che non li conosce, o un plugin che chiede il proxy netguard quando
	// l'host l'ha spento: pluginhost.Entry.SenzaAmbiti): in "applica" il
	// nodo non parte.
	SenzaAmbiti bool
	// IngaggioID è l'ingaggio (model.Engagement) a cui il run è legato, 0 se
	// nessuno. Entra nell'improntaPolicy dell'approvazione del nodo (§2.4)
	// insieme a Ingaggio.Versione, così un ingaggio cambiato/scaduto dopo
	// l'approvazione la invalida.
	IngaggioID uint
	// Ingaggio è l'ingaggio già analizzato (services/engagementstore lo porta
	// qui), nil se il run non è legato a nessuno: senza ingaggio Decidi si
	// comporta identico a prima. Lo stadio decidiIngaggio lo valuta e il suo
	// perimetro confluisce in Decisione.Netguard (sempre in modalità applica).
	Ingaggio *Ingaggio
	// Intrusivita è l'intrusività richiesta dal nodo, derivata dagli Effetti
	// del manifest (IntrusivitaDaEffetti). "" la fa derivare allo stadio
	// dall'Effetti al momento della decisione.
	Intrusivita Intrusivita
}

// intrusivitaRichiesta è l'intrusività del nodo: quella già derivata e posta
// nella richiesta, o, se "", quella derivata ora dagli effetti del manifest.
func (r Richiesta) intrusivitaRichiesta() Intrusivita {
	if r.Intrusivita != "" {
		return r.Intrusivita
	}
	return IntrusivitaDaEffetti(r.Effetti)
}

// Decisione è il risultato di Decidi, da registrare nel run.
type Decisione struct {
	Esito Esito
	// Regola è l'ID della regola che ha deciso, o RegolaCompatibilita.
	Regola string
	// Motivo è leggibile e non contiene mai valori di segreti.
	Motivo string
	// SoloRegistra, con EsitoConsenti, dice che il nodo parte solo perché
	// il team è in modalità "registra": in "applica" sarebbe stato negato,
	// e il Motivo dice perché (ambiti.go).
	SoloRegistra bool
	// Netguard, con EsitoConsenti del controllo dei bersagli (o con
	// EsitoApprovazione, quando il controllo vale per il nodo), sono gli
	// ambiti che l'host passa al plugin per le connessioni dell'esecuzione
	// (plugincontract.Input.NetScope); nil senza controllo dei bersagli.
	Netguard *AmbitiNetguard
}

// AmbitiNetguard sono gli ambiti di un'esecuzione per netguard.
type AmbitiNetguard struct {
	// Modalita è ModalitaApplica (netguard rifiuta le connessioni fuori) o
	// ModalitaRegistra (le scrive nel log e le lascia passare).
	Modalita Modalita
	// Voci sono i Bersagli delle regole consenti dei team del controllo e
	// di "*" (Modello.String), senza doppioni e in ordine. Vuota in
	// applica: nessun host ammesso.
	Voci []string
}

// RegolaCompatibilita è la Regola di una decisione che nessuna regola ha
// negato quando non ci sono regole sui bersagli: si consente come prima
// della policy (§6, passo 3).
const RegolaCompatibilita = "compatibilita"

// motivoCompatibilita è il Motivo di quelle decisioni.
const motivoCompatibilita = "nessuna regola sui bersagli è attiva: modalità di compatibilità, si consente come prima"
