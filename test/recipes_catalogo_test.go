package test

// ricetteRoadmap sono R1..R11 della roadmap, come la sezione 5 le descrive.
// Sono costruite in due meta (ricetteR1R5 e ricetteR6R11, file fratelli) per
// tenere ogni file di test sotto le 200 righe; l'ordine resta R1..R11.
func ricetteRoadmap() []*ricetta {
	out := ricetteR1R5()
	out = append(out, ricetteR6R11()...)
	return out
}
