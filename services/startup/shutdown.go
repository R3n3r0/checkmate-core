package startup

// Shutdown ferma le attività in background (lo scheduler cron, la
// scadenza dei rischi accettati).
func (m *InitServiceImpl) Shutdown() {
	if m.scheduler != nil {
		m.scheduler.Stop()
	}
	if m.fermaScadenze != nil {
		m.fermaScadenze()
	}
	if m.fermaApprovazioni != nil {
		m.fermaApprovazioni()
	}
	if m.fermaPulizia != nil {
		m.fermaPulizia()
	}
	if m.fermaPolicy != nil {
		m.fermaPolicy()
	}
	if m.fermaIngaggi != nil {
		m.fermaIngaggi()
	}
}
