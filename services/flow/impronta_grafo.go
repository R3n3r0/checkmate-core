package flow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go-va-continous-scanner/model"
	"sort"
)

// ImprontaGrafo è l'impronta (sha256) di ciò che determina gli esiti di un
// run: i nodi con ID, plugin e config, e gli edge. Nome e posizione dei nodi
// non contano; la config è confrontata a meno di spazi e ordine delle chiavi.
func ImprontaGrafo(wf model.Workflow) string {
	type nodo struct {
		ID       uint            `json:"id"`
		PluginID string          `json:"plugin_id"`
		Config   json.RawMessage `json:"config"`
	}
	type arco struct {
		Da      uint   `json:"from"`
		DaPorta string `json:"from_port"`
		A       uint   `json:"to"`
		APorta  string `json:"to_port"`
	}
	nodi := make([]nodo, 0, len(wf.Nodes))
	for _, n := range wf.Nodes {
		nodi = append(nodi, nodo{ID: n.ID, PluginID: n.PluginID, Config: configCanonica(n.Config)})
	}
	sort.Slice(nodi, func(i, j int) bool { return nodi[i].ID < nodi[j].ID })
	archi := make([]arco, 0, len(wf.Edges))
	for _, e := range wf.Edges {
		archi = append(archi, arco{Da: e.FromNodeID, DaPorta: e.FromPort, A: e.ToNodeID, APorta: e.ToPort})
	}
	sort.Slice(archi, func(i, j int) bool {
		a, b := archi[i], archi[j]
		if a.Da != b.Da {
			return a.Da < b.Da
		}
		if a.DaPorta != b.DaPorta {
			return a.DaPorta < b.DaPorta
		}
		if a.A != b.A {
			return a.A < b.A
		}
		return a.APorta < b.APorta
	})
	buf, _ := json.Marshal(struct {
		Nodi  []nodo `json:"nodes"`
		Archi []arco `json:"edges"`
	}{nodi, archi})
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])
}

// configCanonica riscrive la config in una forma che non dipende da spazi e
// ordine delle chiavi. Una config che non è JSON valido resta com'è, come
// stringa.
func configCanonica(cfg string) json.RawMessage {
	if cfg == "" {
		return json.RawMessage("null")
	}
	var v any
	if err := json.Unmarshal([]byte(cfg), &v); err == nil {
		if b, err := json.Marshal(v); err == nil {
			return b
		}
	}
	b, _ := json.Marshal(cfg)
	return b
}
