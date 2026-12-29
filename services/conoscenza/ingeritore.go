package conoscenza

import (
	"context"
	"fmt"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/relazioni"
)

// Ingeritore è il punto d'ingest UNIFICATO del layer di conoscenza
// (docs/DESIGN-AUDIT-PRODOTTO.md §9.3): dallo stesso punto in cui oggi un run
// registra le sue relazioni (services/flow → services/relazioni) scrive su
// ENTRAMBE le dimensioni —
//   - il GRAFO, materializzando model.Relation tramite lo Store esistente
//     (relazioni.Store, con la sua logica di fotografia per nodo): riuso puro,
//     nessun matching duplicato;
//   - il VETTORIALE, indicizzando relazioni e finding come documenti su cui
//     l'adapter semantico calcola la similarità.
//
// Ogni documento porta team + ingaggioID (dal runctx.Run tramite RunRif), così
// la conoscenza è PARTIZIONATA per ingaggio e per team, lo stesso modello
// d'accesso di relazioni.LeggiPer: la ricerca non travalica il perimetro.
//
// Invarianti rispettate (§9.5):
//   - a vettoriale spento l'indice è un no-op e resta SOLO il grafo, identico a
//     oggi: la materializzazione delle relazioni è la stessa chiamata di prima;
//   - FAIL-OPEN sul semantico: un errore dell'indicizzazione (endpoint di
//     embeddings irraggiungibile, modello che degrada) resta nel log e NON
//     invalida la materializzazione del grafo — l'opposto dell'enforcement del
//     perimetro, che è fail-closed.
type Ingeritore struct {
	// store materializza model.Relation come fa oggi services/flow: è la
	// dimensione a grafo di default (read-only lato consumatori via grafo).
	store *relazioni.Store
	// grafo è l'aggancio verso un backend a grafo esterno: per l'adattatore di
	// default (grafoRelazioni) Ingerisci è un no-op documentato, perché il grafo
	// è già materializzato dallo store; il metodo viene comunque invocato così
	// che un backend pluggable riceva le scritture dalla stessa interfaccia.
	grafo Grafo
	// vett è la dimensione vettoriale; indiceSpento quando il vettoriale è OFF.
	vett IndiceVettoriale
}

// NuovoIngeritore costruisce l'ingeritore unificato sopra lo store delle
// relazioni, l'adattatore a grafo e l'indice vettoriale. Con vett nil o spento
// scrive solo il grafo. grafo nil salta l'aggancio esterno (resta lo store).
func NuovoIngeritore(store *relazioni.Store, grafo Grafo, vett IndiceVettoriale) *Ingeritore {
	if vett == nil {
		vett = indiceSpento{}
	}
	return &Ingeritore{store: store, grafo: grafo, vett: vett}
}

// Indice espone la dimensione vettoriale su cui l'ingeritore scrive, così chi
// la LEGGE come memoria (il planner ReWOO, §9.4) usa lo STESSO indice che
// l'ingest alimenta, senza costruirne un altro. A vettoriale spento è
// l'indiceSpento (Attivo()==false): il lettore resta in fail-open.
func (i *Ingeritore) Indice() IndiceVettoriale {
	if i == nil {
		return indiceSpento{}
	}
	return i.vett
}

// RunRif identifica il run che emette la conoscenza e porta la sua partizione.
// Team e IngaggioID vengono dal runctx.Run (Team del workflow, ingaggio del
// lancio): 0/"" = conoscenza comune, comportamento storico.
type RunRif struct {
	RunID      uint
	WorkflowID uint
	// Ambito è l'ambito del run (bersaglio normalizzato), come per la
	// materializzazione delle relazioni e dei finding.
	Ambito     string
	Team       string
	IngaggioID uint
}

// IngerisciRun scrive la conoscenza di un run sulle due dimensioni. usciteRel
// e usciteFind sono gli stessi esiti dei nodi già usati per relazioni e
// finding (un nodo riusato da una ripresa non ha guardato di nuovo: le sue
// relazioni/i suoi finding restano quelli salvati).
//
// Torna l'errore della materializzazione del grafo (l'invariante storica): un
// errore qui va trattato come prima. Gli errori della sola dimensione
// vettoriale sono fail-open — restano nel log e non vengono propagati.
func (i *Ingeritore) IngerisciRun(ctx context.Context, rif RunRif, usciteRel []relazioni.Uscita, usciteFind []findings.NodeOutput) error {
	if i == nil {
		return nil
	}
	// 1) GRAFO: materializza model.Relation con la logica per nodo dello store
	// esistente — identica a prima.
	if _, err := i.store.RegistraInAmbito(rif.RunID, rif.WorkflowID, rif.Ambito, usciteRel); err != nil {
		// Errore della dimensione autoritativa: va riportato come prima.
		return err
	}

	// Le relazioni valide del run, raccolte una sola volta con la STESSA
	// funzione dello store (nessun matching duplicato): servono all'aggancio a
	// grafo esterno e alla dimensione vettoriale.
	rels := raccogliRelazioniRun(usciteRel)

	// 2) GRAFO ESTERNO (pluggable): no-op per l'adattatore di default.
	if i.grafo != nil && len(rels) > 0 {
		if err := i.grafo.Ingerisci(ctx, RelazioniDiIngresso{
			RunID: rif.RunID, WorkflowID: rif.WorkflowID, Ambito: rif.Ambito, Relazioni: rels,
		}); err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("conoscenza: ingest sul grafo esterno del run %d fallito", rif.RunID))
		}
	}

	// 3) VETTORIALE: a indice spento è un no-op; per non pagare la costruzione
	// dei documenti quando è OFF, si salta del tutto (comportamento identico a
	// oggi).
	if !i.vett.Attivo() {
		return nil
	}
	docs := documentiDelRun(rif, rels, usciteFind)
	if len(docs) == 0 {
		return nil
	}
	if err := i.vett.Indicizza(ctx, docs...); err != nil {
		// FAIL-OPEN: il semantico è un plus, non un gate. Il grafo è già scritto.
		logger.LogErrorWithLine(err, fmt.Sprintf("conoscenza: indicizzazione vettoriale del run %d non riuscita (la ricerca semantica degrada)", rif.RunID))
	}
	return nil
}

// raccogliRelazioniRun raccoglie le relazioni valide dei soli nodi eseguiti
// davvero, riusando findingkit.RaccogliRelazioni — la stessa funzione dello
// store, così la raccolta è coerente con ciò che viene materializzato.
func raccogliRelazioniRun(uscite []relazioni.Uscita) []findingkit.Relazione {
	var out []findingkit.Relazione
	for _, u := range uscite {
		if !u.Ran || u.Data == nil {
			continue
		}
		r := findingkit.RaccogliRelazioni(u.Data, findingkit.PortaRelazioni)
		out = append(out, r.Relazioni...)
	}
	return out
}
