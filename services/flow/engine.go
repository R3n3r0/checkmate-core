// Package flow contiene l'engine che esegue un workflow: un grafo diretto di
// nodi-plugin (DAG). L'engine è puro — non conosce il database: prende in input
// i nodi e gli edge, li ordina topologicamente, esegue ogni nodo tramite il
// registry dei plugin passando lungo gli edge gli output dei nodi a monte, e
// restituisce i risultati. La persistenza è responsabilità del service.
//
// I nodi indipendenti girano in parallelo (FLOW_MAX_PARALLEL, vedi
// parallel.go): un nodo parte appena tutti i nodi a monte hanno finito, e i
// risultati restano comunque nell'ordine topologico, qualunque sia l'ordine
// in cui i nodi sono davvero finiti.
package flow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// Executor è ciò che l'engine usa per eseguire un plugin. pluginhost.Registry lo
// soddisfa; l'interfaccia serve a testare l'engine senza plugin reali.
//
// Con FLOW_MAX_PARALLEL > 1 Execute viene chiamata da più goroutine insieme,
// anche per lo stesso plugin se l'Executor implementa Concorrenza: deve
// quindi essere sicura per l'uso concorrente.
type Executor interface {
	Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error)
}

// Descrittore permette all'engine di leggere il manifest di un plugin senza
// eseguirlo, per sapere quali nodi aggregano le iterazioni. pluginhost.Registry
// lo soddisfa; se l'Executor non lo implementa, nessun nodo aggrega e il
// comportamento resta quello di prima.
type Descrittore interface {
	ManifestOf(id string) (plugincontract.Manifest, bool)
}

// Concorrenza è facoltativa: dice quante chiamate allo stesso plugin l'engine
// può avere in corso nello stesso momento. 0 (o meno) = nessun limite.
//
// Serve al runtime subprocess, che serve una chiamata alla volta: chi arriva
// mentre il processo è occupato aspetta il proprio turno, e se l'attesa
// avvenisse dentro il runner consumerebbe il timeout del nodo. L'engine
// invece fa la coda prima di far partire il timeout. pluginhost.Registry lo
// soddisfa (1 per i subprocess, nessun limite per i .so). Un Executor che non
// lo implementa vale 1 per plugin: è la scelta prudente, che al più rinuncia
// a un po' di parallelismo.
type Concorrenza interface {
	ChiamateParallele(id string) int
}

// Engine esegue i workflow.
type Engine struct {
	exec Executor
	// NodeTimeout è il tempo massimo concesso a un singolo nodo quando il ctx
	// del chiamante non ha una scadenza propria. Senza, un plugin che non
	// risponde terrebbe fermo il run (e il plugin) per sempre. 0 = nessun
	// limite. Se il ctx ha già una scadenza vale quella: il chiamante sa
	// meglio dell'engine quanto può durare il run.
	NodeTimeout time.Duration
	// MaxParallel è il numero massimo di nodi che, in un run, eseguono un
	// plugin nello stesso momento. 1 (o meno) = esecuzione sequenziale, nodo
	// dopo nodo nell'ordine topologico, come prima del parallelismo.
	MaxParallel int

	// turni limita le chiamate contemporanee allo stesso plugin, fra tutti i
	// run di questo engine (vedi Concorrenza).
	turniMu sync.Mutex
	turni   map[string]chan struct{}
}

// DefaultNodeTimeout è il timeout per nodo di default. È largo apposta: una
// scansione nmap di una rete intera può durare parecchi minuti, e qui si
// vuole fermare un plugin bloccato, non uno lento.
const DefaultNodeTimeout = 10 * time.Minute

// nodeTimeoutEnv permette di cambiare il timeout per nodo senza ricompilare
// (durata Go, es. "30m"; "0" per disattivarlo).
const nodeTimeoutEnv = "FLOW_NODE_TIMEOUT"

func NewEngine(exec Executor) *Engine {
	return &Engine{exec: exec, NodeTimeout: nodeTimeoutFromEnv(), MaxParallel: maxParallelFromEnv()}
}

// nodeTimeoutFromEnv legge FLOW_NODE_TIMEOUT, con DefaultNodeTimeout se assente
// o non valido.
func nodeTimeoutFromEnv() time.Duration {
	v := os.Getenv(nodeTimeoutEnv)
	if v == "" {
		return DefaultNodeTimeout
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return DefaultNodeTimeout
	}
	return d
}

// DefaultMaxParallel è il parallelismo di default di un run.
const DefaultMaxParallel = 4

// limiteParallelismo è il tetto a FLOW_MAX_PARALLEL: oltre, i plugin di rete
// di un solo run basterebbero a saturare l'host e la rete.
const limiteParallelismo = 64

// maxParallelEnv permette di cambiare il parallelismo senza ricompilare.
const maxParallelEnv = "FLOW_MAX_PARALLEL"

// maxParallelFromEnv legge FLOW_MAX_PARALLEL, con DefaultMaxParallel se
// assente o non valido e al massimo limiteParallelismo.
func maxParallelFromEnv() int {
	v := os.Getenv(maxParallelEnv)
	if v == "" {
		return DefaultMaxParallel
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return DefaultMaxParallel
	}
	return min(n, limiteParallelismo)
}

// parallelismo è MaxParallel ricondotto a un valore utilizzabile.
func (e *Engine) parallelismo() int {
	if e.MaxParallel < 1 {
		return 1
	}
	return min(e.MaxParallel, limiteParallelismo)
}

// executeNode esegue un nodo applicando NodeTimeout se il ctx non ha già una
// scadenza.
func (e *Engine) executeNode(ctx context.Context, node model.Node, in plugincontract.Input) (plugincontract.Output, error) {
	if _, ok := ctx.Deadline(); ok || e.NodeTimeout <= 0 {
		return e.exec.Execute(ctx, node.PluginID, in)
	}
	nodeCtx, cancel := context.WithTimeout(ctx, e.NodeTimeout)
	defer cancel()
	out, err := e.exec.Execute(nodeCtx, node.PluginID, in)
	if err != nil && errors.Is(nodeCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		err = fmt.Errorf("timeout del nodo (%s) superato: %w", e.NodeTimeout, err)
	}
	return out, err
}
