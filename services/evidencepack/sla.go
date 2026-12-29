package evidencepack

// slaGravita è l'aderenza SLA per una gravità.
type slaGravita struct {
	Giorni         int
	Aperti         int
	InRitardo      int
	Risolti        int
	RisoltiInTempo int
	// SenzaScadenza sono i risolti di una gravità senza scadenza.
	SenzaScadenza int
}

func (d *dati) slaDi(sev string) *slaGravita {
	s := d.sla[sev]
	if s == nil {
		s = &slaGravita{}
		d.sla[sev] = s
	}
	return s
}

// aderenza è la percentuale dei risolti del periodo entro la scadenza, sui
// risolti che una scadenza l'avevano.
func aderenza(sla map[string]*slaGravita) (float64, bool) {
	tot, ok := 0, 0
	for _, g := range sla {
		tot += g.Risolti - g.SenzaScadenza
		ok += g.RisoltiInTempo
	}
	if tot <= 0 {
		return 0, false
	}
	return 100 * float64(ok) / float64(tot), true
}
