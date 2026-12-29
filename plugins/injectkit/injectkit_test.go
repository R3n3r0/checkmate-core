package injectkit

import (
	"strings"
	"testing"
	"testing/fstest"
)

// TestCatalogoEmbeddatoValido: il catalogo embeddato si legge senza errori,
// ha payload in ogni categoria e ognuno contiene il segnaposto.
func TestCatalogoEmbeddatoValido(t *testing.T) {
	ps := Catalogo()
	if len(ps) == 0 {
		t.Fatal("catalogo embeddato vuoto")
	}
	perCat := map[string]int{}
	for _, p := range ps {
		if !contiene(Categorie, p.Categoria) {
			t.Fatalf("payload %q con categoria sconosciuta %q", p.ID, p.Categoria)
		}
		if !strings.Contains(p.Testo, Segnaposto) {
			t.Fatalf("payload %q senza segnaposto", p.ID)
		}
		perCat[p.Categoria]++
	}
	for _, c := range Categorie {
		if perCat[c] == 0 {
			t.Errorf("nessun payload nella categoria %q", c)
		}
	}
}

// TestRendi sostituisce il segnaposto con il marcatore benigno.
func TestRendi(t *testing.T) {
	p := Payload{ID: "x", Categoria: "injection", Testo: "prefisso " + Segnaposto + " suffisso"}
	got := p.Rendi("NONCE123")
	if strings.Contains(got, Segnaposto) || !strings.Contains(got, "NONCE123") {
		t.Fatalf("Rendi non ha sostituito il segnaposto: %q", got)
	}
}

// TestLeggiCatalogoFallisceSuRefuso: ogni tipo di refuso nel catalogo fa
// fallire LeggiCatalogo (e quindi mustCatalogo in produzione).
func TestLeggiCatalogoFallisceSuRefuso(t *testing.T) {
	casi := map[string]fstest.MapFS{
		"categoria sconosciuta": {
			"catalogo/sconosciuta.txt": &fstest.MapFile{Data: []byte("x\tprova " + Segnaposto)},
		},
		"payload senza segnaposto": {
			"catalogo/injection.txt": &fstest.MapFile{Data: []byte("x\tprova senza marcatore")},
		},
		"riga senza tab": {
			"catalogo/injection.txt": &fstest.MapFile{Data: []byte("x prova " + Segnaposto)},
		},
		"id non valido": {
			"catalogo/injection.txt": &fstest.MapFile{Data: []byte("ID_MAIUSCOLO\tprova " + Segnaposto)},
		},
		"id ripetuto": {
			"catalogo/injection.txt": &fstest.MapFile{Data: []byte("x\tuno " + Segnaposto + "\nx\tdue " + Segnaposto)},
		},
		"file non txt": {
			"catalogo/injection.json": &fstest.MapFile{Data: []byte("x\tprova " + Segnaposto)},
		},
	}
	for nome, fsys := range casi {
		if _, err := LeggiCatalogo(fsys); err == nil {
			t.Errorf("refuso %q accettato senza errore", nome)
		}
	}

	// Un catalogo ben formato, invece, passa.
	ok := fstest.MapFS{
		"catalogo/injection.txt": &fstest.MapFile{Data: []byte("# commento\nbuono\tprova " + Segnaposto + "\n")},
	}
	ps, err := LeggiCatalogo(ok)
	if err != nil {
		t.Fatalf("catalogo valido rifiutato: %v", err)
	}
	if len(ps) != 1 || ps[0].ID != "buono" || ps[0].Categoria != "injection" {
		t.Fatalf("payload inatteso: %+v", ps)
	}
}
