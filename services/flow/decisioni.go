package flow

import (
	"encoding/json"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/services/policy"
	"sync"
)

// chiaveDecisione è un nodo in un giro (Iterazione vuota fuori dai cicli).
type chiaveDecisione struct {
	nodo       uint
	iterazione string
}

// decisioniDelRun raccoglie le decisioni della policy di un run, in JSON
// (dto.PolicyDecision). Il gancio prima scrive da più goroutine insieme.
type decisioniDelRun struct {
	mu sync.Mutex
	m  map[chiaveDecisione]string
	// prosegue: il run riparte dopo un'attesa (Prosegui), e una richiesta
	// di approvazione della policy aperta prima può non servire più.
	prosegue bool
	// chieste: almeno un nodo ha chiesto un'approvazione alla policy in
	// questo giro del run.
	chieste bool
}

// registra salva la decisione sul nodo nel giro iterazione; appr è la
// richiesta di approvazione della decisione, se la policy l'ha chiesta.
func (d *decisioniDelRun) registra(nodo uint, iterazione string, dec policy.Decisione, appr *dto.PolicyApproval) {
	if d == nil {
		return
	}
	pd := dto.PolicyDecision{Esito: string(dec.Esito), Regola: dec.Regola, Motivo: dec.Motivo, SoloRegistra: dec.SoloRegistra, Approvazione: appr}
	pd.Netguard = modoNetguard(dec)
	b, err := json.Marshal(pd)
	if err != nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[chiaveDecisione]string{}
	}
	d.m[chiaveDecisione{nodo, iterazione}] = string(b)
	if appr != nil {
		d.chieste = true
	}
}

// approvazioniChieste dice se un nodo del run ha chiesto un'approvazione.
func (d *decisioniDelRun) approvazioniChieste() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.chieste
}

// di ritorna la decisione sul nodo nel giro iterazione; false se il nodo
// non è passato dalla policy in questo run (saltato, riusato, fermato prima).
func (d *decisioniDelRun) di(nodo uint, iterazione string) (string, bool) {
	if d == nil {
		return "", false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	v, ok := d.m[chiaveDecisione{nodo, iterazione}]
	return v, ok
}

// decisioneSalvata legge la decisione di un NodeRun per la risposta; nil se
// non c'è o non si legge.
func decisioneSalvata(s string) *dto.PolicyDecision {
	if s == "" {
		return nil
	}
	var d dto.PolicyDecision
	if json.Unmarshal([]byte(s), &d) != nil || d.Esito == "" {
		return nil
	}
	return &d
}
