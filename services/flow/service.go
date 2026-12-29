package flow

import (
	"time"

	"encoding/json"

	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/conoscenza"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/policy"

	"gorm.io/gorm"
)

// Service orchestra i workflow: li persiste, li carica e li esegue tramite
// l'Engine sopra il registry dei plugin. La create è transazionale perché deve
// materializzare nodi ed edge in modo coerente (gli edge referenziano gli ID dei
// nodi assegnati dal DB).
type Service struct {
	db       *gorm.DB
	engine   *Engine
	registry Catalogo
	// findings salva i finding prodotti da ogni run, manuale o del cron:
	// entrambi passano da Run.
	findings *findings.Store
	// conoscenza è il punto d'ingest unificato del layer di conoscenza
	// (services/conoscenza, docs/DESIGN-AUDIT-PRODOTTO.md §9.3): a fine run
	// materializza le relazioni emesse dai nodi (porta relations) sul grafo —
	// come prima, per exposure-graph@builtin — e, se il vettoriale è
	// configurato, indicizza relazioni e finding nella dimensione semantica.
	// Di default (IngeritoreSoloGrafo) il vettoriale è spento: comportamento
	// identico a prima.
	conoscenza *conoscenza.Ingeritore

	// onDelete, se impostato, viene chiamato dopo la cancellazione di un
	// workflow: lo usa lo Scheduler per togliere i trigger dal cron.
	onDelete func(workflowID uint)

	// Attese dei run (vedi attesa.go): chi gestisce le richieste di
	// approvazione viene avvisato quando un run si ferma WAITING, e quando
	// un run in attesa non può più proseguire. nil = nessuno.
	dopoAttesa    func(runID uint)
	annullaAttesa func(runID uint, motivo string)

	// finding trovati dagli ultimi run letti (riepilogo.go).
	trovati memoriaTrovati

	// fonte dà le regole della policy (services/policystore, con quelle del
	// DB); nil = solo le variabili d'ambiente (policy.RegoleDa).
	fonte policy.Fonte
	// orologio dà l'ora delle decisioni della policy, con cui si valutano
	// le finestre delle regole; nil = time.Now. I test lo sostituiscono.
	orologio func() time.Time
	// approvazioni apre le richieste delle regole con esito
	// "approvazione" (UsaApprovazioni); nil = un nodo che ne chiede una
	// fallisce.
	approvazioni Approvazioni
	// ingaggi risolve l'ingaggio/perimetro di un run legato
	// (services/engagementstore, UsaIngaggi); nil = nessun ingaggio collegato,
	// e un run con IngaggioID 0 (il default) si decide identico a prima.
	ingaggi Ingaggi
}

// Catalogo è ciò che il servizio usa dei plugin: eseguirli e leggerne
// l'entry. pluginhost.Registry lo soddisfa, e così il decoratore che aggiunge
// i nodi built-in (services/agent).
type Catalogo interface {
	Executor
	Get(id string) (pluginhost.Entry, bool)
}

// ValidatoreConfig è implementato dal catalogo che sa verificare la config
// di un nodo prima di salvarlo (oggi: il nodo agente). Meglio rifiutare il
// workflow alla creazione che scoprire una config sbagliata al run.
type ValidatoreConfig interface {
	ValidaConfig(pluginID string, config json.RawMessage) error
}

func NewService(db *gorm.DB, registry Catalogo) *Service {
	s := &Service{
		db:         db,
		engine:     NewEngine(registry),
		registry:   registry,
		findings:   findings.NewStore(db),
		conoscenza: conoscenza.IngeritoreSoloGrafo(db),
	}
	s.findings.SetImpronteRun(s.ImpronteRun)
	return s
}

// UsaPolicy collega la fonte delle regole della policy: l'avvio vi mette lo
// store delle regole del DB. Senza, valgono le sole variabili d'ambiente.
func (s *Service) UsaPolicy(f policy.Fonte) { s.fonte = f }

// UsaIngaggi collega lo store degli ingaggi/perimetro
// (docs/DESIGN-AUDIT-PRODOTTO.md §1.4): un run legato a un ingaggio
// (runctx.Run.IngaggioID) proietta il perimetro, le finestre e la soglia di
// intrusività nello stadio dell'ingaggio di policy.Decidi. Senza, un run con
// IngaggioID 0 (il default) si decide identico a prima; un run legato a un
// ingaggio senza store collegato è fail-closed per l'offensivo
// (risolviIngaggio).
func (s *Service) UsaIngaggi(i Ingaggi) { s.ingaggi = i }

// UsaConoscenza collega l'ingeritore del layer di conoscenza
// (services/conoscenza): l'avvio vi passa l'ingeritore con l'adapter
// vettoriale configurato. Senza, vale l'ingeritore solo-grafo creato in
// NewService (vettoriale spento, comportamento identico a oggi). nil non
// sostituisce quello di default.
func (s *Service) UsaConoscenza(i *conoscenza.Ingeritore) {
	if i != nil {
		s.conoscenza = i
	}
}

// regole sono le regole con cui decidere un nodo: quelle delle variabili,
// rilette a ogni nodo come prima, e quelle della fonte, dalla memoria.
func (s *Service) regole() *policy.Insieme { return policy.RegoleDa(s.fonte, helper.GetEnv) }

// adesso è l'ora delle decisioni della policy (orologio, o time.Now).
func (s *Service) adesso() time.Time {
	if s.orologio != nil {
		return s.orologio()
	}
	return time.Now()
}

// Findings ritorna lo store dei finding usato dal servizio.
func (s *Service) Findings() *findings.Store { return s.findings }
