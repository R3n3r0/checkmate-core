package findings

import (
	"fmt"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"

	"gorm.io/gorm"
)

// registrazione raccoglie lo stato mutabile di una registra: gli eventi e le
// transizioni accumulati nella transazione, le statistiche e il contesto del
// run (workflow, run, ambito, orologio). tx è la transazione in corso.
type registrazione struct {
	tx         *gorm.DB
	workflowID uint
	runID      uint
	ambito     string
	now        time.Time

	// events sono gli eventi dello storico (new/changed/reopened/resolved).
	events []model.FindingEvent
	// triageEvents sono i cambi di triage che il run provoca (vedi applica
	// per quelli delle persone).
	triageEvents []model.FindingTriageEvent
	trans        []Transizione
	stats        RunStats
}

// evento accoda un evento dello storico per il finding f.
func (r *registrazione) evento(f *model.Finding, t model.FindingEventType) {
	r.events = append(r.events, model.FindingEvent{
		FindingID: f.ID, WorkflowID: r.workflowID, RunID: r.runID, Type: t,
		Severity: f.Severity, Asset: f.Asset, Title: f.Title, CreatedAt: r.now,
	})
}

// registra è il corpo di RecordRunNodes e RecordRunPartial. soloNodi limita
// la risoluzione ai finding dei nodi eseguiti che hanno guardato.
func (s *Store) registra(runID, workflowID uint, ambito string, status model.RunStatus, outputs []NodeOutput, currentNodes []uint, soloNodi bool) (RunStats, []Transizione, error) {
	var current map[uint]bool
	if currentNodes != nil {
		current = make(map[uint]bool, len(currentNodes))
		for _, id := range currentNodes {
			current[id] = true
		}
	}
	c := collectNodes(outputs)
	ranNodes, anyUnknown := nodiEseguiti(outputs, soloNodi)

	r := &registrazione{
		workflowID: workflowID, runID: runID, ambito: ambito,
		stats: RunStats{Seen: len(c.Findings), Skipped: c.Skipped, Overflow: c.Overflow, Duplicates: c.Duplicates},
	}
	if c.Skipped > 0 {
		logger.LogInfo(fmt.Sprintf("run %d: %d finding non validi scartati", runID, c.Skipped))
	}
	if c.Overflow > 0 {
		logger.LogInfo(fmt.Sprintf("run %d: %d finding oltre il limite di %d scartati; nessun finding verrà risolto da questo run",
			runID, c.Overflow, MaxPerRun))
	}
	resolve := status == model.RunSuccess && c.Overflow == 0

	defer s.lock(workflowID)()
	r.now = s.now()

	err := s.db.Transaction(func(tx *gorm.DB) error {
		r.tx = tx
		var existing []model.Finding
		if err := tx.Where("workflow_id = ?", workflowID).Find(&existing).Error; err != nil {
			return err
		}
		byFP := indicePerFingerprint(existing)

		seen := make(map[string]bool, len(c.Findings))
		created, err := r.aggiornaEsistenti(c, byFP, seen)
		if err != nil {
			return err
		}
		if err := r.creaNuovi(created); err != nil {
			return err
		}
		if resolve {
			if err := r.risolviSpariti(existing, seen, ranNodes, anyUnknown, soloNodi, current); err != nil {
				return err
			}
		}
		return r.inserisciEventi()
	})
	if err != nil {
		return r.stats, nil, err
	}
	if r.stats.New+r.stats.Changed+r.stats.Reopened+r.stats.Resolved > 0 {
		logger.LogInfo(fmt.Sprintf("run %d (workflow %d): finding visti %d, nuovi %d, cambiati %d, riaperti %d, risolti %d",
			runID, workflowID, r.stats.Seen, r.stats.New, r.stats.Changed, r.stats.Reopened, r.stats.Resolved))
	}
	return r.stats, r.trans, nil
}

// nodiEseguiti dice, per ogni nodo, se "ha guardato" e se un'uscita senza
// NodeID ha guardato (anyUnknown). Un nodo ha guardato se in ogni sua
// esecuzione del run è riuscito e ha emesso l'uscita findings, anche vuota. I
// plugin non la emettono quando il controllo non è avvenuto (host giù,
// handshake fallito): in quel caso l'assenza di un finding non vuol dire che
// il problema sia sparito. Con un nodo che itera basta un giro senza findings
// per non risolvere nulla di suo. Con soloNodi le uscite senza NodeID non
// contano.
func nodiEseguiti(outputs []NodeOutput, soloNodi bool) (map[uint]bool, bool) {
	ranNodes := map[uint]bool{}
	anyUnknown := false
	for _, o := range outputs {
		_, looked := o.Output.Data[plugincontract.FindingsPort]
		ok := o.Ran && looked
		if prev, seen := ranNodes[o.NodeID]; seen {
			ok = prev && ok
		}
		ranNodes[o.NodeID] = ok
		if o.NodeID == 0 && ok {
			anyUnknown = true
		}
	}
	if soloNodi {
		anyUnknown = false
	}
	return ranNodes, anyUnknown
}

// indicePerFingerprint indicizza i finding esistenti per fingerprint. I
// puntatori guardano nel backing array di existing, condiviso col chiamante.
func indicePerFingerprint(existing []model.Finding) map[string]*model.Finding {
	byFP := make(map[string]*model.Finding, len(existing))
	for i := range existing {
		byFP[existing[i].Fingerprint] = &existing[i]
	}
	return byFP
}
