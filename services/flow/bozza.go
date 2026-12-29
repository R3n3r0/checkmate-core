package flow

import (
	"fmt"

	"go-va-continous-scanner/dto"
)

// ValidaBozza verifica un grafo senza salvarlo: le stesse regole della
// create (plugin caricati, config accettata dal plugin, ingressi
// obbligatori collegati, porte esistenti e di tipo compatibile) più quelle
// che la create lascia al run, cioè chiavi dei nodi uniche e grafo
// aciclico. La usa la bozza da linguaggio naturale (services/nlbuilder):
// una proposta che la console mostra come valida deve poi salvarsi ed
// eseguirsi.
func (s *Service) ValidaBozza(req *dto.WorkflowCreateRequest) error {
	if req == nil || len(req.Nodes) == 0 {
		return fmt.Errorf("la bozza non ha nodi")
	}
	viste := make(map[string]bool, len(req.Nodes))
	for _, n := range req.Nodes {
		if n.Key == "" {
			return fmt.Errorf("nodo %q senza chiave", n.Name)
		}
		if viste[n.Key] {
			return fmt.Errorf("chiave nodo duplicata: %q", n.Key)
		}
		viste[n.Key] = true
	}
	if err := s.validateGraph(req); err != nil {
		return err
	}
	return aciclico(req)
}

// aciclico verifica con l'algoritmo di Kahn che gli edge non formino un
// ciclo: l'engine lo scoprirebbe solo al run (topoSort).
func aciclico(req *dto.WorkflowCreateRequest) error {
	entranti := make(map[string]int, len(req.Nodes))
	uscenti := map[string][]string{}
	for _, n := range req.Nodes {
		entranti[n.Key] = 0
	}
	for _, e := range req.Edges {
		entranti[e.ToKey]++
		uscenti[e.FromKey] = append(uscenti[e.FromKey], e.ToKey)
	}
	coda := []string{}
	for _, n := range req.Nodes {
		if entranti[n.Key] == 0 {
			coda = append(coda, n.Key)
		}
	}
	visitati := 0
	for len(coda) > 0 {
		k := coda[0]
		coda = coda[1:]
		visitati++
		for _, dopo := range uscenti[k] {
			entranti[dopo]--
			if entranti[dopo] == 0 {
				coda = append(coda, dopo)
			}
		}
	}
	if visitati != len(req.Nodes) {
		return fmt.Errorf("il grafo contiene un ciclo: un workflow è un DAG, nessun nodo può tornare a monte")
	}
	return nil
}

// ValidaCron verifica un'espressione cron con le regole della creazione di
// un trigger (sintassi robfig/cron e distanza minima fra le attivazioni),
// senza crearlo.
func (s *Scheduler) ValidaCron(expr string) error {
	return s.checkInterval(expr)
}
