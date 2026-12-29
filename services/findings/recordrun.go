package findings

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// RecordRun aggiorna i finding di un workflow con l'esito di un run.
//
//   - un finding mai visto viene creato (evento new);
//   - uno aperto con gravità o titolo diversi viene aggiornato (changed);
//   - uno risolto che ricompare torna aperto (reopened);
//   - solo se il run è SUCCESS, gli aperti che il run non ha riportato
//     diventano risolti (resolved). Un run fallito può non aver visto un
//     finding perché il nodo che lo produce non è arrivato in fondo: dedurne
//     che il problema è sparito sarebbe un falso negativo. Per lo stesso
//     motivo non si risolve nulla quando il run ha superato MaxPerRun.
//
// Tutto avviene in una transazione.
func (s *Store) RecordRun(runID, workflowID uint, status model.RunStatus, outputs []plugincontract.Output) (RunStats, error) {
	nodes := make([]NodeOutput, len(outputs))
	for i, o := range outputs {
		nodes[i] = NodeOutput{Ran: true, Output: o}
	}
	return s.RecordRunNodes(runID, workflowID, status, nodes, nil)
}

// RecordRunNodes è RecordRun con il nodo di provenienza di ogni uscita: la
// risoluzione si limita ai finding dei nodi che il run ha eseguito (Ran).
// Uscite senza NodeID valgono per tutto il workflow, come in RecordRun.
//
// currentNodes sono i nodi che il workflow ha adesso. Salvare un workflow ne
// ricrea i nodi con id nuovi: un finding legato a un nodo che non esiste più è
// orfano, e per lui vale la regola per workflow (si risolve se il run è
// riuscito e non l'ha visto). nil = nessuna informazione, nessun orfano.
func (s *Store) RecordRunNodes(runID, workflowID uint, status model.RunStatus, outputs []NodeOutput, currentNodes []uint) (RunStats, error) {
	return s.RecordRunNodesInAmbito(runID, workflowID, "", status, outputs, currentNodes)
}

// RecordRunNodesInAmbito è RecordRunNodes per un run con parametri: i
// finding visti passano all'ambito del run, e si risolvono solo quelli che
// sono già di quell'ambito (vedi model.Finding.Scope).
func (s *Store) RecordRunNodesInAmbito(runID, workflowID uint, ambito string, status model.RunStatus, outputs []NodeOutput, currentNodes []uint) (RunStats, error) {
	stats, _, err := s.registra(runID, workflowID, ambito, status, outputs, currentNodes, false)
	return stats, err
}

// Transizione è un passaggio di stato che un run ha appena registrato, con
// la riga del finding com'è dopo il run (per resolved, com'era prima, con lo
// stato già risolto).
type Transizione struct {
	Tipo    model.FindingEventType
	Finding model.Finding
	// GravitaPrecedente è, per changed, la gravità prima del run.
	GravitaPrecedente string
	// Cambi è, per changed, cosa è cambiato: severity, title, evidence.
	// Un cambio delle sole evidenze non entra nella storia (FindingEvent):
	// lì "changed" vuol dire gravità o titolo diversi.
	Cambi []string
}

// Cambi possibili di una Transizione changed.
const (
	CambioGravita  = "severity"
	CambioTitolo   = "title"
	CambioEvidenze = "evidence"
)

// RecordRunPartial registra, a run ancora in corso, i finding dei nodi già
// eseguiti, e ritorna le transizioni. Serve ai nodi che devono sapere cosa
// il run ha cambiato nello storico (finding-events@builtin): l'engine li
// esegue per ultimi, quando il resto del run è finito, e prima chiama
// questa funzione con gli esiti raccolti fin lì (flow.Opzioni.PrimaFase).
//
// ok dice se quegli esiti sono tutti riusciti: senza, non si risolve nulla,
// come per un run FAILED. La risoluzione è più stretta di RecordRunNodes:
// solo i finding il cui nodo è fra quelli eseguiti con successo che hanno
// guardato. Per i finding orfani o senza nodo la regola per workflow
// richiede di sapere che nessun nodo del run li riporterà, e i nodi che
// girano dopo potrebbero farlo: si risolvono, se è il caso, a fine run.
//
// A fine run RecordRunNodes riceve tutte le uscite, comprese queste: ritrova
// gli stessi finding già aggiornati e non registra due volte gli stessi
// eventi.
func (s *Store) RecordRunPartial(runID, workflowID uint, ok bool, outputs []NodeOutput) (RunStats, []Transizione, error) {
	return s.RecordRunPartialInAmbito(runID, workflowID, "", ok, outputs)
}

// RecordRunPartialInAmbito è RecordRunPartial per un run con parametri.
func (s *Store) RecordRunPartialInAmbito(runID, workflowID uint, ambito string, ok bool, outputs []NodeOutput) (RunStats, []Transizione, error) {
	status := model.RunSuccess
	if !ok {
		status = model.RunFailed
	}
	return s.registra(runID, workflowID, ambito, status, outputs, nil, true)
}
