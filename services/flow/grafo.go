package flow

import (
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"strconv"
)

// partiziona separa i nodi a valle di un iteratore in quelli che girano dentro
// il ciclo e quelli che lo chiudono aggregando. Un collettore fa da confine: ciò
// che sta oltre non appartiene più al ciclo, e non compare in nessuno dei due
// gruppi — lo esegue il ciclo principale, quando l'ordine topologico ci arriva.
func partiziona(c *contesto, da uint, valle []model.Node) (dentro, collettori []model.Node) {
	nelCiclo := map[uint]bool{}
	confine := map[uint]bool{}
	perID := map[uint]model.Node{}
	for _, n := range valle {
		perID[n.ID] = n
	}

	var visita func(uint)
	visita = func(id uint) {
		for _, next := range c.adiacenti[id] {
			if nelCiclo[next] || confine[next] {
				continue
			}
			n, ok := perID[next]
			if !ok {
				continue
			}
			if c.aggrega != nil && c.aggrega(n) {
				confine[next] = true // il ciclo si ferma qui
				continue
			}
			nelCiclo[next] = true
			visita(next)
		}
	}
	visita(da)

	for _, n := range valle {
		switch {
		case nelCiclo[n.ID]:
			dentro = append(dentro, n)
		case confine[n.ID]:
			collettori = append(collettori, n)
		}
	}
	return dentro, collettori
}

// filtra ritorna i nodi di valle appartenenti ai gruppi indicati, mantenendo
// l'ordine topologico originale.
func filtra(valle []model.Node, gruppi ...[]model.Node) []model.Node {
	voluti := map[uint]bool{}
	for _, g := range gruppi {
		for _, n := range g {
			voluti[n.ID] = true
		}
	}
	var out []model.Node
	for _, n := range valle {
		if voluti[n.ID] {
			out = append(out, n)
		}
	}
	return out
}

// discendenti ritorna i nodi di `resto` raggiungibili da `da`, mantenendo
// l'ordine topologico in cui compaiono.
func discendenti(c *contesto, da uint, resto []model.Node) []model.Node {
	raggiunti := map[uint]bool{}
	var visita func(uint)
	visita = func(id uint) {
		for _, next := range c.adiacenti[id] {
			if raggiunti[next] {
				continue
			}
			raggiunti[next] = true
			visita(next)
		}
	}
	visita(da)

	var out []model.Node
	for _, n := range resto {
		if raggiunti[n.ID] {
			out = append(out, n)
		}
	}
	return out
}

// etichetta compone l'identificativo dell'iterazione, annidando con il punto.
func etichetta(padre string, idx int) string {
	if padre == "" {
		return strconv.Itoa(idx)
	}
	return padre + "." + strconv.Itoa(idx)
}

func copiaOutput(m map[uint]plugincontract.Output) map[uint]plugincontract.Output {
	out := make(map[uint]plugincontract.Output, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func copiaBool(m map[uint]bool) map[uint]bool {
	out := make(map[uint]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// configDelNodo è la config del nodo come Input.Config.
func configDelNodo(node model.Node) json.RawMessage {
	if node.Config == "" {
		return nil
	}
	return json.RawMessage(node.Config)
}

// topoSort ordina i nodi con l'algoritmo di Kahn e rileva i cicli. Ritorna i
// nodi in un ordine tale che ogni nodo compaia dopo tutti i suoi predecessori.
func topoSort(nodes []model.Node, edges []model.Edge) ([]model.Node, error) {
	byID := make(map[uint]model.Node, len(nodes))
	indeg := make(map[uint]int, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
		indeg[n.ID] = 0
	}
	adj := map[uint][]uint{}
	for _, ed := range edges {
		if _, ok := byID[ed.FromNodeID]; !ok {
			return nil, fmt.Errorf("edge da nodo inesistente %d", ed.FromNodeID)
		}
		if _, ok := byID[ed.ToNodeID]; !ok {
			return nil, fmt.Errorf("edge verso nodo inesistente %d", ed.ToNodeID)
		}
		adj[ed.FromNodeID] = append(adj[ed.FromNodeID], ed.ToNodeID)
		indeg[ed.ToNodeID]++
	}

	// Coda dei nodi senza dipendenze. Iteriamo su `nodes` (non sulla mappa) per
	// un ordine deterministico a parità di grado d'ingresso.
	var queue []uint
	for _, n := range nodes {
		if indeg[n.ID] == 0 {
			queue = append(queue, n.ID)
		}
	}

	var order []model.Node
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		order = append(order, byID[id])
		for _, next := range adj[id] {
			indeg[next]--
			if indeg[next] == 0 {
				queue = append(queue, next)
			}
		}
	}

	if len(order) != len(nodes) {
		return nil, fmt.Errorf("il workflow contiene un ciclo: impossibile ordinare i nodi")
	}
	return order, nil
}
