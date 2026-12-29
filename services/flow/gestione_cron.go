package flow

import "fmt"

func (s *Scheduler) unschedule(triggerID uint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.entries[triggerID]; ok {
		s.cron.Remove(e.entry)
		delete(s.entries, triggerID)
	}
}

// UnscheduleWorkflow toglie dal cron tutti i trigger di un workflow. Il
// servizio la chiama quando il workflow viene cancellato.
func (s *Scheduler) UnscheduleWorkflow(workflowID uint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, e := range s.entries {
		if e.workflowID == workflowID {
			s.cron.Remove(e.entry)
			delete(s.entries, id)
		}
	}
}

// Scheduled dice quanti trigger sono attualmente nel cron (per i test e la
// diagnostica).
func (s *Scheduler) Scheduled() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

// Fire esegue subito il job di un trigger, come farebbe il cron al tick,
// anche se lo scatto precedente è recente (ma non se è ancora in corso).
func (s *Scheduler) Fire(triggerID uint) error {
	s.mu.Lock()
	e, ok := s.entries[triggerID]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("trigger %d non pianificato", triggerID)
	}
	s.fire(triggerID, e.workflowID, true)
	return nil
}
