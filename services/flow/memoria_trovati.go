package flow

import (
	"go-va-continous-scanner/dto"
	"sync"
)

// Tetti della memoria dei finding dei run: quanti run, e quanti finding al
// più per run (un run più grande si rilegge ogni volta, ma non occupa la
// memoria degli altri).
const (
	maxTrovatiInMemoria = 32
	maxTrovatiPerRun    = 20000
)

// memoriaTrovati tiene i finding degli ultimi run letti, i più vecchi
// escono per primi.
type memoriaTrovati struct {
	mu     sync.Mutex
	ordine []uint
	per    map[uint][]dto.RunFinding
}

func (m *memoriaTrovati) leggi(runID uint) ([]dto.RunFinding, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.per[runID]
	return t, ok
}

func (m *memoriaTrovati) metti(runID uint, t []dto.RunFinding) {
	if len(t) > maxTrovatiPerRun {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.per == nil {
		m.per = map[uint][]dto.RunFinding{}
	}
	if _, ok := m.per[runID]; ok {
		return
	}
	if len(m.ordine) >= maxTrovatiInMemoria {
		delete(m.per, m.ordine[0])
		m.ordine = m.ordine[1:]
	}
	m.ordine = append(m.ordine, runID)
	m.per[runID] = t
}
