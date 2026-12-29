// Package relazioni materializza le relazioni dei run: a fine run l'host
// salva, per ogni nodo eseguito con successo, gli archi che il nodo ha emesso
// sulla porta convenzionale relations (plugins/findingkit), al posto di
// quelli del run precedente. exposure-graph@builtin li rilegge per unire nel
// grafo gli inventari di workflow diversi (k8s-audit in un workflow,
// cspm-check in un altro, gli scanner in un terzo).
//
// Le relazioni non hanno un ciclo di vita come i finding: sono la fotografia
// dell'ultima esecuzione riuscita del nodo. Un nodo saltato, fallito o
// riusato da una ripresa lascia le sue com'erano.
package relazioni

import (
	"encoding/json"
	"sort"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/accesso"
	"gorm.io/gorm"
)

// MaxPerNodo è il tetto delle relazioni salvate per nodo: lo stesso di
// findingkit.MaxRelazioni, oltre il quale RaccogliRelazioni scarta.
const MaxPerNodo = findingkit.MaxRelazioni

// Uscita è l'esito di un nodo come serve allo store: le sue porte e se è
// stato eseguito davvero (riuscito, non riusato da una ripresa).
type Uscita struct {
	NodeID uint
	Ran    bool
	Data   map[string]any
}

// Store legge e scrive le relazioni materializzate.
type Store struct{ db *gorm.DB }

// NewStore crea lo store.
func NewStore(db *gorm.DB) *Store { return &Store{db: db} }

// Registra sostituisce le relazioni dei nodi del run che le hanno emesse.
// Un nodo conta solo se tutte le sue esecuzioni del run (i giri di un ciclo
// compresi) sono riuscite: una fotografia parziale cancellerebbe archi che
// esistono ancora. Ritorna quante relazioni ha scritto.
func (s *Store) Registra(runID, workflowID uint, uscite []Uscita) (int, error) {
	return s.RegistraInAmbito(runID, workflowID, "", uscite)
}

// RegistraInAmbito è Registra per un run con parametri: la fotografia di un
// nodo è per ambito, e un run su un altro bersaglio non cancella le
// relazioni del primo.
func (s *Store) RegistraInAmbito(runID, workflowID uint, ambito string, uscite []Uscita) (int, error) {
	type perNodo struct {
		ok   bool
		dati []map[string]any
	}
	nodi := map[uint]*perNodo{}
	for _, u := range uscite {
		n := nodi[u.NodeID]
		if n == nil {
			n = &perNodo{ok: true}
			nodi[u.NodeID] = n
		}
		if !u.Ran {
			n.ok = false
			continue
		}
		if v, ok := u.Data[findingkit.PortaRelazioni]; ok && v != nil {
			n.dati = append(n.dati, map[string]any{findingkit.PortaRelazioni: v})
		}
	}
	ids := make([]uint, 0, len(nodi))
	for id, n := range nodi {
		if n.ok && len(n.dati) > 0 {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	scritte := 0
	err := s.db.Transaction(func(tx *gorm.DB) error {
		for _, id := range ids {
			// I giri di un ciclo si sommano: RaccogliRelazioni toglie i
			// doppioni fra un giro e l'altro.
			lista := make([]any, 0, len(nodi[id].dati))
			for _, d := range nodi[id].dati {
				lista = append(lista, d[findingkit.PortaRelazioni])
			}
			r := findingkit.RaccogliRelazioni(map[string]any{findingkit.PortaRelazioni: lista}, findingkit.PortaRelazioni)
			if err := tx.Unscoped().Where("workflow_id = ? AND node_id = ? AND scope = ?", workflowID, id, ambito).Delete(&model.Relation{}).Error; err != nil {
				return err
			}
			righe := make([]model.Relation, 0, len(r.Relazioni))
			for _, rel := range r.Relazioni {
				r := riga(rel, runID, workflowID, id)
				r.Scope = ambito
				righe = append(righe, r)
			}
			if len(righe) > 0 {
				if err := tx.CreateInBatches(&righe, 500).Error; err != nil {
					return err
				}
			}
			scritte += len(righe)
		}
		return nil
	})
	return scritte, err
}

func riga(r findingkit.Relazione, runID, workflowID, nodeID uint) model.Relation {
	m := model.Relation{
		WorkflowID: workflowID, NodeID: nodeID, RunID: runID,
		Src: r.Src, Dst: r.Dst, Type: r.Tipo,
		SrcLabel: r.SrcLabel, DstLabel: r.DstLabel, SrcKind: r.SrcKind, DstKind: r.DstKind,
	}
	if len(r.Attributi) > 0 {
		// Valida ha già verificato che si serializzano entro 4 KiB.
		if b, err := json.Marshal(r.Attributi); err == nil {
			m.Attributes = string(b)
		}
	}
	return m
}

// Leggi ritorna le relazioni materializzate dei workflow indicati (tutti se
// workflowIDs è vuoto), senza doppioni fra nodi e workflow, al massimo
// limite. Il secondo valore è vero se ce n'erano di più.
func (s *Store) Leggi(workflowIDs []uint, limite int) ([]findingkit.Relazione, bool, error) {
	return s.LeggiPer(workflowIDs, limite, accesso.Pieno)
}

// LeggiPer è Leggi con le sole relazioni dei workflow che acc vede.
func (s *Store) LeggiPer(workflowIDs []uint, limite int, acc accesso.Accesso) ([]findingkit.Relazione, bool, error) {
	const blocco = 1000
	out := []findingkit.Relazione{}
	viste := map[string]bool{}
	var ultimo uint
	for {
		q := s.db.Model(&model.Relation{}).Where("id > ?", ultimo)
		if len(workflowIDs) > 0 {
			q = q.Where("workflow_id IN ?", workflowIDs)
		}
		if !acc.Tutto {
			q = q.Where("workflow_id IN (?)", s.db.Model(&model.Workflow{}).Select("id").Where("team IN ?", acc.Visibili()))
		}
		var righe []model.Relation
		if err := q.Order("id").Limit(blocco).Find(&righe).Error; err != nil {
			return nil, false, err
		}
		for _, m := range righe {
			ultimo = m.ID
			r := findingkit.Relazione{
				Src: m.Src, Dst: m.Dst, Tipo: m.Type,
				SrcLabel: m.SrcLabel, DstLabel: m.DstLabel, SrcKind: m.SrcKind, DstKind: m.DstKind,
			}
			if m.Attributes != "" {
				_ = json.Unmarshal([]byte(m.Attributes), &r.Attributi)
			}
			// Una riga scritta a mano nel database non deve arrivare al grafo
			// senza gli stessi controlli della porta.
			if r.Valida() != nil || viste[r.Chiave()] {
				continue
			}
			if len(out) >= limite {
				return out, true, nil
			}
			viste[r.Chiave()] = true
			out = append(out, r)
		}
		if len(righe) < blocco {
			return out, false, nil
		}
	}
}

// CancellaNodi cancella le relazioni dei nodi tolti da un workflow. Senza
// la tabella (i database parziali dei test) non fa nulla.
func CancellaNodi(tx *gorm.DB, workflowID uint, nodi []uint) error {
	if len(nodi) == 0 || !tx.Migrator().HasTable(&model.Relation{}) {
		return nil
	}
	return tx.Unscoped().Where("workflow_id = ? AND node_id IN ?", workflowID, nodi).Delete(&model.Relation{}).Error
}

// CancellaWorkflow cancella le relazioni di un workflow.
func CancellaWorkflow(tx *gorm.DB, workflowID uint) error {
	if !tx.Migrator().HasTable(&model.Relation{}) {
		return nil
	}
	return tx.Unscoped().Where("workflow_id = ?", workflowID).Delete(&model.Relation{}).Error
}
