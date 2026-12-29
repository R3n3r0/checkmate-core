// Il planner ReWOO (docs/DESIGN-AUDIT-PRODOTTO.md §5.1/§5.2/§5.4) è il secondo
// nodo built-in dell'orchestrazione, accanto al worker ReAct agent@builtin.
//
// Differenza con il worker: il worker (run.go) ragiona a ogni passo con eino
// react, scegliendo a runtime quale strumento chiamare. Il planner NON usa
// react: fa UNA SOLA Generate per DECOMPORRE l'ingaggio del run in un PIANO di
// task, e poi non ri-ragiona (è il senso di ReWOO). Il piano è DATI, non azioni:
// l'esecuzione la fa l'engine (parte 2), un task alla volta, ri-validando
// perimetro e policy AL LANCIO (le finestre si valutano all'ora di esecuzione,
// non qui).
//
// Vincolo cardine (§5.2): un'azione offensiva che richiede approvazione NON può
// essere una tool-call di un agente (policy.go esitoDellaChiamata la trasforma
// in errore: l'agente non sospende un turno). Il planner le emette come NODI del
// flow, marcati "da gated": l'engine li fa passare da approval-gate o da una
// regola policy "approvazione". I task di ricognizione non distruttivi diventano
// invece worker ReAct (agent@builtin). La classifica recon/offensivo la decide
// il CATALOGO (le liste della config, categoria/effetti del manifest), MAI il
// modello: il testo del modello è un dato non fidato come ogni altro.
//
// Come il worker, il planner gira nell'host come DECORATORE del registry: un
// Executor che intercetta il proprio ID e delega tutto il resto a inner. Riusa
// gli strumenti anti prompt-injection del worker (prompt/delimita/nonce), la
// fabbrica del modello, la sorgente LLM (mai un client nuovo), la policy e
// l'orologio.
package agent

import (
	"context"
	"errors"
	"time"

	"go-va-continous-scanner/services/conoscenza"
	"go-va-continous-scanner/services/policy"
)

// Il planner è un nodo built-in come l'agente: gira nell'host (deve leggere il
// catalogo dei plugin e interrogare la policy), quindi ha il runtime "builtin"
// che nessun plugin installato può avere.
const (
	NomePlanner = "planner"
	IDPlanner   = NomePlanner + "@" + string(RuntimeBuiltin)
)

// Porte di uscita del planner.
const (
	// PortPiano porta il piano completo (dati serializzabili) per la console.
	PortPiano = "plan"
	// PortReportPlanner è il riepilogo testuale del piano.
	PortReportPlanner = "report"
	// PortTask è la porta su cui l'engine riceve un task RECON alla volta quando
	// itera il piano (Output.Items): il fan-out ReWOO sull'iterazione nativa
	// dell'engine (§5.3). Qui escono SOLO i task di ricognizione (DaGated=false),
	// che iterano verso il worker ReAct agent@builtin. Non è il planner a
	// eseguire i task.
	PortTask = "task"
	// PortTaskOffensivo è la porta dedicata ai task OFFENSIVI (DaGated=true),
	// §5.2: supporto STRUTTURALE al vincolo cardine «l'offensivo è un NODO, non
	// una tool-call». Gli offensivi NON escono su PortTask (finirebbero al
	// worker ReAct: spreco, e l'engine instrada per edge del grafo, non legge
	// Compito.Nodo) e NON iterano insieme al recon (l'engine assorbe nel ciclo
	// tutti i discendenti dell'iteratore: un task offensivo su un ramo fratello
	// verrebbe saltato). Escono come LISTA (dati, non Items) su questa porta
	// dedicata, da collegare nel grafo dell'ingaggio a nodi plugin gated /
	// approval-gate, così ogni azione offensiva è SEMPRE un nodo da approvare.
	PortTaskOffensivo = "task_offensivo"
)

// Tipi di task del piano.
const (
	// TaskRecon è un task di ricognizione non distruttivo: lo esegue un worker
	// ReAct (agent@builtin) come nodo del flow.
	TaskRecon = "recon"
	// TaskOffensivo è un'azione offensiva: diventa un NODO del flow gated da
	// approvazione (mai una tool-call), §5.2.
	TaskOffensivo = "offensivo"
)

// Limiti della config del planner. Il planner fa una sola chiamata al modello
// (ReWOO), quindi non ha "passi" come il worker: il budget è sul numero di task
// del piano e sulla lunghezza dell'ingaggio/della memoria data al modello.
const (
	defaultMaxTask  = 12
	tettoMaxTask    = 40
	maxObiettivoPln = 4000
	maxStrumentiPln = 40
	// unaSolaGenerate è il tetto di chiamate al modello: il planner ne fa una
	// (ReWOO). Il wrapper lo impone perché resti vero anche a codice futuro.
	unaSolaGenerate = 1
	// kMemoria è quanti ricordi della conoscenza si danno al modello.
	kMemoria = 8
	// maxMemoriaModello è quanto della memoria arriva al modello.
	maxMemoriaModello = 8 << 10
)

// errPlannerSenzaIngaggio: il planner è stato invocato senza un run legato a un
// ingaggio. Il planner DECOMPONE l'ingaggio del run: senza ingaggio non si
// attiva (comportamento identico a prima dell'orchestrazione).
var errPlannerSenzaIngaggio = errors.New("planner: il run non è legato a un ingaggio: il planner decompone l'ingaggio del run e non si attiva senza")

// Memoria è la dimensione semantica della conoscenza che il planner usa come
// MEMORIA del bersaglio (§9.4): la soddisfa services/conoscenza.IndiceVettoriale.
// nil o spenta ⇒ nessuna memoria (FAIL-OPEN: il piano si fa comunque, §9.5), al
// contrario del perimetro che è fail-closed. Il CHIAMANTE (il planner) ha già
// validato il perimetro: gira nel contesto dell'ingaggio del run, quindi la
// ricerca è partizionata per team+ingaggioID del run e non travalica il
// perimetro.
type Memoria interface {
	Cerca(ctx context.Context, testo string, filtri conoscenza.Filtri, k int) ([]conoscenza.Risultato, error)
	Attivo() bool
}

// DettagliIngaggio sono il nome e la descrizione liberi di un ingaggio, come li
// scrive chi lo crea: un DATO NON FIDATO (testo d'utente che potrebbe contenere
// istruzioni) che entra nel prompt del planner solo fra delimitatori.
type DettagliIngaggio struct {
	Nome        string
	Descrizione string
}

// FonteIngaggio dà la descrizione dell'ingaggio del run da decomporre. nil = il
// planner pianifica dalla sola config (objective, fidata) e dal perimetro; con
// una fonte il nome/la descrizione arricchiscono il piano, come dato non fidato.
// FAIL-OPEN: un errore non ferma il piano.
type FonteIngaggio interface {
	DescrizioneIngaggio(id uint) (DettagliIngaggio, error)
}

// Pianificatore decora il registry con il nodo planner@builtin. Stesso schema
// di Executor (services/agent/executor.go): intercetta il proprio ID e delega
// tutto il resto a inner, così compare nell'elenco dei plugin con un manifest
// come gli altri e può chiamare il catalogo del registry decorato (di solito
// sopra Executor, così il planner vede anche agent@builtin).
type Pianificatore struct {
	inner Registro
	// NuovoModello costruisce il modello; i test lo sostituiscono con un finto
	// che non usa la rete. In produzione è modelloOpenAI.
	NuovoModello FabbricaModello
	// LLM dà endpoint, chiave e modello di default: l'host vi collega le
	// impostazioni. Planner e worker riusano la STESSA sorgente, mai un client
	// nuovo (§5.6).
	LLM SorgenteLLM
	// Policy dà le regole con cui fare l'anteprima della decisione per ogni
	// task; nil = solo le variabili d'ambiente, come per il worker.
	Policy policy.Fonte
	// Ricordi è la memoria dalla conoscenza; nil o spenta = nessuna memoria
	// (fail-open).
	Ricordi Memoria
	// Ingaggi dà nome/descrizione dell'ingaggio del run come dato non fidato;
	// nil = il planner usa la sola config e il perimetro (fail-open).
	Ingaggi FonteIngaggio
	// regole e orologio sono i ganci di test, non esportati, come su Executor.
	regole   func() *policy.Insieme
	orologio func() time.Time
}
