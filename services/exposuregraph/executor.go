// Package exposuregraph implementa il nodo exposure-graph@builtin: unisce in
// un grafo gli asset, i loro servizi e le loro debolezze (i finding aperti
// dello storico di tutti i workflow, con il triage e i metadati degli host,
// più quelli del run corrente) e le relazioni fra entità (quelle
// materializzate dai run, services/relazioni, più quelle del run), e cerca i
// percorsi dall'internet ai crown jewel. Ogni percorso è un finding
// attack-path; il grafo dei percorsi è il render della console.
//
// Assorbe cloud-attack-path: la stessa ricerca vale per gli archi di
// k8s-audit e cspm-check (workload, nodi, identità, ruoli, risorse cloud)
// come per gli host degli scanner.
//
// È un decoratore del registry come sla-breaches: gestisce da sé il suo ID e
// passa tutto il resto al registry. Il modello dei finding è quello dei kind
// derivati (docs/plugin-dev/03-findings.md): emette solo finding del suo kind
// attack-path, con le impronte delle debolezze in evidence.members, e solo
// quando ha visto tutto ciò che doveva vedere.
package exposuregraph

import (
	"context"
	"errors"
	"fmt"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/runctx"
)

// Registro è ciò che il nodo usa del registry dei plugin, lo stesso insieme
// di slabreach.Registro: il decoratore può stare sopra o sotto gli altri.
type Registro interface {
	Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error)
	ManifestOf(id string) (plugincontract.Manifest, bool)
	Get(id string) (pluginhost.Entry, bool)
	List() []pluginhost.Entry
}

// Sorgente sono i finding e i metadati degli host; findings.Store la
// soddisfa.
type Sorgente interface {
	Each(f findings.Filter, limit int, fn func(dto.FindingDTO) error) error
	MetaFor(hosts []string) (map[string]model.AssetMeta, error)
}

// Relazioni sono le relazioni materializzate; relazioni.Store le soddisfa.
type Relazioni interface {
	LeggiPer(workflowIDs []uint, limite int, acc accesso.Accesso) ([]findingkit.Relazione, bool, error)
}

// Executor decora il registry con il nodo exposure-graph.
type Executor struct {
	inner Registro
	// Findings e Relazioni vanno impostati dopo la creazione del servizio
	// dei workflow. nil = il nodo fallisce.
	Findings  Sorgente
	Relazioni Relazioni
}

// New decora il registry.
func New(inner Registro) *Executor { return &Executor{inner: inner} }

// errLettura è l'errore che arriva al run quando il database non risponde:
// il messaggio del database resta nel log dell'host.
var errLettura = errors.New("lettura dello storico per il grafo di esposizione fallita")

func (e *Executor) esegui(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	imp, err := parseConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if e.Findings == nil || (imp.storico && e.Relazioni == nil) {
		return plugincontract.Output{}, fmt.Errorf("storico dei finding non disponibile")
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, err
	}
	ctx, annulla := context.WithTimeout(ctx, imp.timeout)
	defer annulla()

	d := &dati{}
	if imp.run {
		d.leggiIngressi(in.Data)
		if imp.attesi > 0 && d.ingressi < imp.attesi {
			d.avvisa(fmt.Sprintf("arrivati %d ingressi su %d attesi: findings non emessa, i percorsi già aperti restano aperti", d.ingressi, imp.attesi))
			d.incompleto = true
		}
		if !imp.storico && d.ingressi == 0 {
			return plugincontract.Output{}, fmt.Errorf("source run senza ingressi: collega findings o relations, oppure usa source history")
		}
	}
	if err := e.leggiStorico(ctx, imp, d); err != nil {
		return plugincontract.Output{}, err
	}
	g, err := costruisci(ctx, imp, d, e.Findings)
	if err != nil {
		return plugincontract.Output{}, err
	}
	ricerca := cerca(ctx, g, imp)
	if ricerca.scaduto {
		if err := context.Cause(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			// Il run è stato annullato: non è un timeout della ricerca.
			return plugincontract.Output{}, err
		}
		d.avvisa(fmt.Sprintf("ricerca dei percorsi oltre %s: findings non emessa. Restringi il perimetro o abbassa max_depth", imp.timeout))
		d.incompleto = true
	}
	return uscita(g, imp, d, ricerca), nil
}

// leggiStorico legge dal database i finding aperti e attivi del perimetro e
// le relazioni materializzate e, con gli ingressi del run, le impronte
// soppresse dal triage: un falso positivo non è una debolezza neanche quando
// arriva dal run.
func (e *Executor) leggiStorico(ctx context.Context, imp impostazioni, d *dati) error {
	// Un workflow di un team legge solo i finding e le relazioni dei
	// workflow del team e di quelli comuni.
	perimetro := runctx.PerimetroDi(ctx)
	var acc *accesso.Accesso
	if !perimetro.Tutto {
		acc = &perimetro
	}
	if imp.run {
		soppressi := map[string]bool{}
		filtro := findings.Filter{Status: model.FindingOpen, Triage: findings.TriageSuppressed, Accesso: acc}
		if err := e.Findings.Each(filtro, MaxFindings, func(f dto.FindingDTO) error {
			soppressi[f.Fingerprint] = true
			return ctx.Err()
		}); err != nil {
			return erroreLettura(ctx)
		}
		d.soppressi = soppressi
	}
	if !imp.storico {
		return nil
	}
	filtro := findings.Filter{Status: model.FindingOpen, Triage: findings.TriageActive, WorkflowIDs: imp.workflow, Accesso: acc}
	letti := 0
	if err := e.Findings.Each(filtro, imp.maxFinding+1, func(f dto.FindingDTO) error {
		letti++
		if letti > imp.maxFinding {
			return nil
		}
		d.aggiungiStorico(f)
		return ctx.Err()
	}); err != nil {
		return erroreLettura(ctx)
	}
	if letti > imp.maxFinding {
		d.avvisa(fmt.Sprintf("più di %d finding aperti nello storico: findings non emessa, i percorsi già aperti restano aperti. Restringi workflow_ids o alza max_findings", imp.maxFinding))
		d.incompleto = true
	}
	rs, oltre, err := e.Relazioni.LeggiPer(imp.workflow, findingkit.MaxRelazioni, perimetro)
	if err != nil {
		return erroreLettura(ctx)
	}
	if oltre {
		d.avvisa(fmt.Sprintf("più di %d relazioni materializzate: findings non emessa. Restringi workflow_ids", findingkit.MaxRelazioni))
		d.incompleto = true
	}
	d.relStorico = len(rs)
	d.relazioni = append(d.relazioni, rs...)
	return nil
}

// erroreLettura è l'errore di una lettura fallita: l'annullamento del run
// se è quello, altrimenti errLettura.
func erroreLettura(ctx context.Context) error {
	if c := ctx.Err(); c != nil {
		return c
	}
	return errLettura
}
