// Package nlbuilder implementa nl-workflow-builder, la funzione della
// console che traduce una richiesta in italiano in una BOZZA di workflow:
// grafo di nodi ed edge più, se chiesta, un'espressione cron.
//
// Il modello è quello delle impostazioni (endpoint OpenAI o compatibile,
// come l'agente) e riceve il catalogo dei plugin installati, con le porte
// tipizzate e i campi della config; risponde in structured output con
// l'enum degli ID installati, e ripiega su JSON mode con gli endpoint che
// non lo conoscono. La proposta passa dal validatore del flow (plugin,
// config, porte e tipi, DAG) e da controlli propri (bersagli solo
// espliciti, segreti solo come nomi *_env, cron); se non passa, il modello
// ha fino a due round di riparazione con gli errori del validatore.
//
// Il costruttore non salva e non esegue nulla: la bozza torna alla console,
// che la mostra nell'editor; salvarla è il normale salvataggio del
// workflow, con i permessi di chi lo fa.
package nlbuilder

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/services/settings"
)

// Limiti della richiesta e della bozza.
const (
	// MaxRichiesta è la lunghezza massima della descrizione, in caratteri.
	MaxRichiesta = 4000
	// MaxNodi e MaxEdge sono il tetto della bozza: oltre, è meglio
	// costruire a mano.
	MaxNodi = 25
	MaxEdge = 60
	// MaxRiparazioni sono i round in cui il modello corregge la bozza dopo
	// il rifiuto del validatore.
	MaxRiparazioni = 2
	// maxChiamate è il tetto delle richieste all'endpoint per una bozza,
	// ripieghi di formato compresi.
	maxChiamate = 6
	// maxConfigNodo è il tetto della config di un nodo, in byte.
	maxConfigNodo = 16 << 10
	maxNomeNodo   = 150
	maxNote       = 2000
	// timeoutBozza limita la generazione intera.
	timeoutBozza = 4 * time.Minute
	// MaxInCorso sono le bozze generate insieme: ogni bozza consuma token.
	MaxInCorso = 2
)

// Errori che il controller traduce in uno stato HTTP.
var (
	// ErrRichiesta: la descrizione non è valida (400).
	ErrRichiesta = errors.New("richiesta non valida")
	// ErrOccupato: troppe bozze in corso (429).
	ErrOccupato = errors.New("troppe bozze in generazione: riprova fra poco")
	// ErrLLM: il modello non è configurato o l'endpoint ha fallito (502).
	ErrLLM = errors.New("modello LLM")
)

// Builder genera le bozze.
type Builder struct {
	Catalogo   Catalogo
	Validatore Validatore
	// Cron valida l'espressione proposta (flow.Scheduler.ValidaCron); nil
	// = solo la sintassi non viene verificata qui.
	Cron func(expr string) error
	LLM  SorgenteLLM

	// client sostituisce il client HTTP dell'endpoint nei test.
	client *http.Client
	posti  chan struct{}
}

// Proponi genera la bozza per la descrizione. Ritorna una bozza anche non
// valida (Valid false, con gli errori): la console li mostra.
func (b *Builder) Proponi(ctx context.Context, prompt string) (*Bozza, error) {
	prompt, err := normalizzaRichiesta(prompt)
	if err != nil {
		return nil, err
	}
	if b.posti != nil {
		select {
		case b.posti <- struct{}{}:
			defer func() { <-b.posti }()
		default:
			return nil, ErrOccupato
		}
	}
	if b.LLM == nil || b.Catalogo == nil || b.Validatore == nil {
		return nil, fmt.Errorf("%w: costruttore non configurato", ErrLLM)
	}
	cfg, err := b.LLM(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLLM, err)
	}
	modello := cfg.Model
	if modello == "" {
		modello = settings.DefaultModello
	}
	ctx, cancel := context.WithTimeout(ctx, timeoutBozza)
	defer cancel()

	cat, ids := catalogo(b.Catalogo.List())
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: nessun plugin installato da proporre", ErrRichiesta)
	}
	nonce, err := nuovoNonce()
	if err != nil {
		return nil, err
	}
	catJSON, _ := json.Marshal(cat)
	msgs := []messaggio{
		{Role: "system", Content: promptSistema(nonce)},
		{Role: "user", Content: promptUtente(string(catJSON), prompt, nonce)},
	}
	schema := schemaRisposta(ids)
	ammessi := make(map[string]pluginhost.Entry, len(ids))
	for _, e := range b.Catalogo.List() {
		if !escluso(e) {
			ammessi[e.ID] = e
		}
	}

	out := &Bozza{Model: modello, Endpoint: netguard.Oscura(cfg.BaseURL)}
	modo, chiamate := modoSchema, 0
	for round := 0; round <= MaxRiparazioni; round++ {
		var testo string
		for {
			if chiamate == maxChiamate {
				return nil, fmt.Errorf("%w: troppe richieste all'endpoint per una bozza", ErrLLM)
			}
			chiamate++
			testo, err = b.chiamata(ctx, cfg, modello, msgs, modo, schema)
			if errors.Is(err, errFormato) && modo != modoLibero {
				modo++
				continue
			}
			break
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("%w: %v", ErrLLM, err)
		}
		out.Rounds = round + 1
		out.Format = modo.String()

		req, cron, note, errori := b.interpreta(testo, prompt, ammessi)
		out.Name, out.Notes, out.Cron = req.Name, note, cron
		out.Nodes, out.Edges = req.Nodes, req.Edges
		out.Errors = errori
		if len(errori) == 0 {
			out.Valid = true
			break
		}
		// Riparazione: il modello rivede la sua risposta con gli errori del
		// validatore, che sono testo nostro (non della richiesta).
		msgs = append(msgs,
			messaggio{Role: "assistant", Content: tronca(testo, 60000)},
			messaggio{Role: "user", Content: promptRiparazione(errori)},
		)
	}
	posiziona(out)
	out.Warnings = avvisi(out)
	return out, nil
}
