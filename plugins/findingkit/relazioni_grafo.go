package findingkit

import "encoding/json"

// RenderGrafo produce il Render di un nodo con UI "graph": nodi ed archi
// ricavati dalle relazioni, con etichette e tipi dei capi. Oltre
// MaxNodiGrafo nodi o MaxArchiGrafo archi il grafo e' troncato e
// "truncated" e' vero: la console non disegna in modo leggibile di piu', e i
// dati completi restano sulla porta relations.
func RenderGrafo(rs []Relazione) json.RawMessage {
	type nodo struct {
		ID    string `json:"id"`
		Label string `json:"label"`
		Kind  string `json:"kind,omitempty"`
	}
	type arco struct {
		Source string `json:"source"`
		Target string `json:"target"`
		Type   string `json:"type"`
	}
	indice := map[string]int{}
	nodi := []nodo{}
	archi := []arco{}
	troncato := false
	aggiungi := func(id, label, kind string) bool {
		if i, ok := indice[id]; ok {
			if nodi[i].Label == id && label != "" {
				nodi[i].Label = label
			}
			if nodi[i].Kind == "" {
				nodi[i].Kind = kind
			}
			return true
		}
		if len(nodi) >= MaxNodiGrafo {
			return false
		}
		if label == "" {
			label = id
		}
		indice[id] = len(nodi)
		nodi = append(nodi, nodo{ID: id, Label: label, Kind: kind})
		return true
	}
	for _, r := range rs {
		if len(archi) >= MaxArchiGrafo {
			troncato = true
			break
		}
		if !aggiungi(r.Src, r.SrcLabel, r.SrcKind) || !aggiungi(r.Dst, r.DstLabel, r.DstKind) {
			troncato = true
			continue
		}
		archi = append(archi, arco{Source: r.Src, Target: r.Dst, Type: r.Tipo})
	}
	out := map[string]any{"nodes": nodi, "edges": archi}
	if troncato {
		out["truncated"] = true
	}
	b, _ := json.Marshal(out)
	return b
}
