package lockfilekit

import (
	"fmt"

	"golang.org/x/mod/modfile"
)

// --- Go --------------------------------------------------------------------------

func leggiGoMod(b []byte) ([]Dipendenza, error) {
	// Parse e non ParseLax: ParseLax ignora le direttive replace, che
	// cambiano il modulo usato davvero.
	f, err := modfile.Parse("go.mod", b, nil)
	if err != nil {
		return nil, fmt.Errorf("go.mod non interpretabile: %v", err)
	}
	sostituiti := map[string]*modfile.Replace{}
	for _, r := range f.Replace {
		sostituiti[r.Old.Path] = r
	}
	var out []Dipendenza
	for _, r := range f.Require {
		d := Dipendenza{Nome: r.Mod.Path, Versione: r.Mod.Version}
		if rep, ok := sostituiti[r.Mod.Path]; ok {
			if rep.New.Version == "" {
				d.NonRisolta = "sostituito da un percorso locale (replace)"
			} else {
				d.Nome, d.Versione = rep.New.Path, rep.New.Version
			}
		}
		out = append(out, d)
	}
	return out, nil
}
