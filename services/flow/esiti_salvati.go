package flow

import (
	"encoding/json"
	"errors"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"time"
)

// outputSalvato è la forma di NodeRun.Output: il plugincontract.Output
// completo (Data, Render, Items, ItemsPort), più quello che il JSON da solo
// perderebbe.
type outputSalvato struct {
	plugincontract.Output
	// ItemsVuoti distingue Items vuoto da assente: con omitempty una lista
	// vuota sparirebbe, e alla ripresa un ciclo da zero elementi (i cui
	// collettori girano con liste vuote) diventerebbe un nodo che non itera.
	ItemsVuoti bool `json:"items_empty,omitempty"`
}

func salvaOutput(out plugincontract.Output) string {
	buf, err := json.Marshal(outputSalvato{Output: out, ItemsVuoti: out.Items != nil && len(out.Items) == 0})
	if err != nil {
		// Un valore non serializzabile (può capitare con un .so): l'esito
		// resta senza output e non sarà riusabile.
		return ""
	}
	return string(buf)
}

// risultatoSalvato ricostruisce l'esito di un nodo da un NodeRun. false se
// l'output di un nodo riuscito non si legge: quel nodo non si può riusare e
// alla ripresa conta come mai eseguito.
//
// I valori tornano come li ha decodificati JSON (numeri float64, liste []any,
// oggetti map[string]any): è la forma che arriva già oggi da un plugin
// subprocess, mentre un .so a valle di un .so può vedere tipi diversi da
// quelli di un run normale.
func risultatoSalvato(nr model.NodeRun) (NodeResult, bool) {
	r := NodeResult{
		NodeID: nr.NodeID, Status: nr.Status, Iterazione: nr.Iterazione,
		Riusato: nr.Reused, CicloCompleto: nr.CicloCompleto,
		Durata: time.Duration(nr.DurataMs) * time.Millisecond,
		Policy: nr.Policy,
	}
	if nr.Error != "" {
		r.Err = errors.New(nr.Error)
	}
	if nr.Status != model.RunSuccess {
		return r, true
	}
	var o outputSalvato
	if err := json.Unmarshal([]byte(nr.Output), &o); err != nil {
		return r, false
	}
	if o.ItemsVuoti && o.Items == nil {
		o.Items = []any{}
	}
	r.Output = o.Output
	return r, true
}

// nodeRunDi è la riga da salvare per l'esito di un nodo.
func nodeRunDi(runID uint, nr NodeResult) model.NodeRun {
	row := model.NodeRun{
		RunID:         runID,
		NodeID:        nr.NodeID,
		Status:        nr.Status,
		Output:        salvaOutput(nr.Output),
		Iterazione:    nr.Iterazione,
		Reused:        nr.Riusato,
		CicloCompleto: nr.CicloCompleto,
		DurataMs:      nr.Durata.Milliseconds(),
	}
	if nr.Err != nil {
		row.Error = nr.Err.Error()
	}
	// Un nodo riusato non è passato dalla policy in questo run: la
	// decisione che porta è di quello ripreso.
	if !nr.Riusato {
		row.Policy = nr.Policy
	}
	return row
}
