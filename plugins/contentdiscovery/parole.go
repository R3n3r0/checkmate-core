package main

import (
	"bufio"
	_ "embed"
	"fmt"
	"slices"
	"strings"
)

//go:embed parole.txt
var paroleTxt string

// Voce e' una voce del dizionario: un percorso relativo alla directory e la
// sua categoria.
type Voce struct {
	Categoria string
	Percorso  string
}

// Categorie sono quelle ammesse in parole.txt e in categories.
var Categorie = []string{"vcs", "backup", "config", "debug", "admin", "auth", "api", "upload", "docs", "generic", "public"}

// Dizionario e' parole.txt letto all'avvio. Una voce malformata fa fallire
// il caricamento del plugin, cosi' un refuso nel file non passa i test.
var Dizionario = mustDizionario(paroleTxt)

func mustDizionario(testo string) []Voce {
	v, err := LeggiDizionario(testo)
	if err != nil {
		panic(err)
	}
	return v
}

// LeggiDizionario legge le righe "<categoria> <percorso>", saltando vuote e
// commenti. Le voci doppie sono un errore.
func LeggiDizionario(testo string) ([]Voce, error) {
	var out []Voce
	visti := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(testo))
	for n := 1; sc.Scan(); n++ {
		riga := strings.TrimSpace(sc.Text())
		if riga == "" || strings.HasPrefix(riga, "#") {
			continue
		}
		cat, perc, ok := strings.Cut(riga, " ")
		perc = strings.TrimSpace(perc)
		if !ok || !slices.Contains(Categorie, cat) {
			return nil, fmt.Errorf("parole.txt riga %d: categoria mancante o sconosciuta", n)
		}
		if err := ValidaVoce(perc); err != nil {
			return nil, fmt.Errorf("parole.txt riga %d: %w", n, err)
		}
		if visti[perc] {
			return nil, fmt.Errorf("parole.txt riga %d: %s ripetuta", n, perc)
		}
		visti[perc] = true
		out = append(out, Voce{Categoria: cat, Percorso: perc})
	}
	return out, sc.Err()
}

// scegliVoci compone il dizionario della scansione: quello del plugin (o
// solo le sue categorie scelte) piu' le voci di words, senza doppioni.
func scegliVoci(cfg config) ([]Voce, error) {
	for _, c := range cfg.Categories {
		if !slices.Contains(Categorie, c) {
			return nil, fmt.Errorf("categoria %q sconosciuta: ammesse %s", tronca(c, 20), strings.Join(Categorie, ", "))
		}
	}
	var out []Voce
	visti := map[string]bool{}
	if cfg.Wordlist == "builtin" {
		for _, v := range Dizionario {
			if len(cfg.Categories) == 0 || slices.Contains(cfg.Categories, v.Categoria) {
				out = append(out, v)
				visti[v.Percorso] = true
			}
		}
	}
	for _, w := range cfg.Words {
		w = strings.TrimSpace(w)
		if err := ValidaVoce(w); err != nil {
			return nil, fmt.Errorf("words: %w", err)
		}
		if !visti[w] {
			visti[w] = true
			out = append(out, Voce{Categoria: "generic", Percorso: w})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nessuna voce da cercare con queste categorie")
	}
	return out, nil
}
