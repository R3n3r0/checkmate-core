package flow

import (
	"context"
	"sync"

	"go-va-continous-scanner/model"
)

// diario registra l'ordine in cui i plugin finiscono e le chiamate a
// PrimaFase.
type diario struct {
	mu     sync.Mutex
	voci   []string
	fasi   int
	visti  []uint
	pulito bool
}

func (d *diario) scrivi(s string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.voci = append(d.voci, s)
}

func (d *diario) posizione(s string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, v := range d.voci {
		if v == s {
			return i
		}
	}
	return -1
}

func (d *diario) opzioni() Opzioni {
	return Opzioni{
		Barriera: func(n model.Node) bool { return n.PluginID == "eventi" },
		PrimaFase: func(_ context.Context, rs []NodeResult, ok bool) {
			d.mu.Lock()
			defer d.mu.Unlock()
			d.fasi++
			d.pulito = ok
			for _, r := range rs {
				d.visti = append(d.visti, r.NodeID)
			}
			d.voci = append(d.voci, "prima-fase")
		},
	}
}
