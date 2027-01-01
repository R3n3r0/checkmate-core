// Package catalog alimenta il Workflow Hub della dashboard: elenca i playbook
// disponibili e ne fornisce la definizione da importare. L'Hub non sa da dove
// vengono: una Source è l'origine. Oggi c'è solo quella incorporata nel binario
// (playbook gratuiti, open-core); l'edizione commerciale aggiunge una Source
// che parla con un feed remoto e gestisce l'acquisto, senza toccare né l'Hub né
// questa interfaccia.
package catalog

import "go-va-continous-scanner/dto"

// Source è un'origine di playbook per l'Hub.
type Source interface {
	// List restituisce i metadati dei playbook offerti da questa origine.
	List() []dto.CatalogEntry
	// Get restituisce la definizione importabile di un playbook per ID.
	Get(id string) (*dto.WorkflowExport, bool)
}

// Service unisce più origini in un solo catalogo, nell'ordine in cui sono
// registrate: il primo a conoscere un ID vince.
type Service struct {
	sources []Source
}

func NewService(sources ...Source) *Service {
	return &Service{sources: sources}
}

// List concatena le voci di tutte le origini.
func (s *Service) List() []dto.CatalogEntry {
	entries := make([]dto.CatalogEntry, 0)
	for _, src := range s.sources {
		entries = append(entries, src.List()...)
	}
	return entries
}

// Get cerca il playbook fra le origini, nell'ordine di registrazione.
func (s *Service) Get(id string) (*dto.WorkflowExport, bool) {
	for _, src := range s.sources {
		if wf, ok := src.Get(id); ok {
			return wf, true
		}
	}
	return nil, false
}
