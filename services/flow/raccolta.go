package flow

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// raccogli estrae da un giro concluso i valori destinati ai collettori, nell'
// ordine degli edge.
func raccogli(c *contesto, collettori []model.Node, finali map[uint]plugincontract.Output, attivi map[uint]bool) map[uint]map[string][]any {
	out := map[uint]map[string][]any{}
	for _, col := range collettori {
		for _, ed := range c.incoming[col.ID] {
			if !attivi[ed.FromNodeID] {
				continue
			}
			up := finali[ed.FromNodeID]
			if up.Data == nil {
				continue
			}
			if v, ok := up.Data[ed.FromPort]; ok && v != nil {
				if out[col.ID] == nil {
					out[col.ID] = map[string][]any{}
				}
				out[col.ID][ed.ToPort] = append(out[col.ID][ed.ToPort], v)
			}
		}
	}
	return out
}

// conAttesa dice se fra le voci c'è un nodo in attesa.
func conAttesa(voci []voce) bool {
	for _, v := range voci {
		if v.attesa {
			return true
		}
	}
	return false
}

func senzaErrori(voci []voce) bool {
	for _, v := range voci {
		if v.err != nil {
			return false
		}
	}
	return true
}
