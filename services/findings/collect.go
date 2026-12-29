package findings

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

// Collected è il risultato di Collect.
type Collected struct {
	Findings []plugincontract.Finding
	// Nodes[i] è il nodo che ha prodotto Findings[i] (0 se ignoto).
	Nodes                         []uint
	Skipped, Overflow, Duplicates int
}

// NodeOutput è l'uscita di un nodo in un run. Ran dice se il nodo è stato
// eseguito con successo: solo i suoi finding possono essere risolti.
type NodeOutput struct {
	NodeID uint
	Ran    bool
	Output plugincontract.Output
}

// Collect estrae i finding da Output.Data["findings"] di ogni nodo. Ogni
// elemento è decodificato nel formato plugincontract.Finding e normalizzato:
// quelli non validi vengono scartati e contati. A parità di fingerprint vince
// la gravità più alta. Oltre MaxPerRun finding distinti il resto è scartato.
func Collect(outputs []plugincontract.Output) Collected {
	nodes := make([]NodeOutput, len(outputs))
	for i, o := range outputs {
		nodes[i] = NodeOutput{Ran: true, Output: o}
	}
	return collectNodes(nodes)
}

// CollectNodes è Collect con il nodo di ogni uscita: Nodes dice chi ha
// prodotto ogni finding.
func CollectNodes(nodes []NodeOutput) Collected { return collectNodes(nodes) }

func collectNodes(outputs []NodeOutput) Collected {
	var c Collected
	index := map[string]int{}
	for _, no := range outputs {
		out := no.Output
		raw, ok := out.Data[plugincontract.FindingsPort]
		if !ok || raw == nil {
			continue
		}
		// Il valore può arrivare come []any (subprocess, JSON) o come slice
		// tipizzata (plugin .so): passare da JSON li tratta allo stesso modo.
		buf, err := json.Marshal(raw)
		if err != nil {
			c.Skipped++
			continue
		}
		var items []json.RawMessage
		if err := json.Unmarshal(buf, &items); err != nil {
			// Non è una lista: l'intera uscita è inutilizzabile.
			c.Skipped++
			continue
		}
		for _, item := range items {
			var f plugincontract.Finding
			if err := json.Unmarshal(item, &f); err != nil || !f.Normalize() {
				c.Skipped++
				continue
			}
			fp := f.Fingerprint()
			if i, dup := index[fp]; dup {
				c.Duplicates++
				prev := c.Findings[i]
				if f.Severity.Rank() > prev.Severity.Rank() {
					c.Findings[i] = mergeFinding(f, prev)
					c.Nodes[i] = no.NodeID
				} else {
					c.Findings[i] = mergeFinding(prev, f)
				}
				continue
			}
			if len(c.Findings) >= MaxPerRun {
				c.Overflow++
				continue
			}
			index[fp] = len(c.Findings)
			c.Findings = append(c.Findings, f)
			c.Nodes = append(c.Nodes, no.NodeID)
		}
	}
	return c
}

// mergeFinding unisce due versioni dello stesso finding: vince win (gravità,
// titolo, dettaglio), ma evidenze e riferimenti dell'altra si aggiungono.
// Serve ai plugin che arricchiscono i finding a monte (kev-check, epss-score):
// a parità di gravità la loro versione non vince, e senza unione le evidenze
// che aggiungono andrebbero perse.
func mergeFinding(win, other plugincontract.Finding) plugincontract.Finding {
	if len(other.Evidence) > 0 {
		ev := make(map[string]any, len(win.Evidence)+len(other.Evidence))
		for k, v := range other.Evidence {
			ev[k] = v
		}
		for k, v := range win.Evidence {
			ev[k] = v
		}
		win.Evidence = ev
	}
	if len(other.References) > 0 {
		seen := make(map[string]bool, len(win.References))
		refs := append([]string{}, win.References...)
		for _, r := range refs {
			seen[r] = true
		}
		for _, r := range other.References {
			if !seen[r] {
				seen[r] = true
				refs = append(refs, r)
			}
		}
		win.References = refs
	}
	return win
}
