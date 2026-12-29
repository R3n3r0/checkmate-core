package nlbuilder

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// normalizzaRichiesta verifica la descrizione e toglie i caratteri di
// controllo (a capo e tab restano).
func normalizzaRichiesta(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", fmt.Errorf("%w: la descrizione non è testo UTF-8", ErrRichiesta)
	}
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	switch n := utf8.RuneCountInString(s); {
	case n == 0:
		return "", fmt.Errorf("%w: descrivi il workflow che vuoi", ErrRichiesta)
	case n < 10:
		return "", fmt.Errorf("%w: descrizione troppo breve", ErrRichiesta)
	case n > MaxRichiesta:
		return "", fmt.Errorf("%w: descrizione di %d caratteri, al massimo %d", ErrRichiesta, n, MaxRichiesta)
	}
	return s, nil
}

// posiziona dispone i nodi a livelli, da sinistra a destra in ordine
// topologico: la console poi può rifare il layout.
func posiziona(bz *Bozza) {
	livello := make(map[string]int, len(bz.Nodes))
	for i := 0; i < len(bz.Nodes); i++ {
		cambiato := false
		for _, e := range bz.Edges {
			if l := livello[e.FromKey] + 1; l > livello[e.ToKey] && l < len(bz.Nodes) {
				livello[e.ToKey] = l
				cambiato = true
			}
		}
		if !cambiato {
			break
		}
	}
	righe := map[int]int{}
	for i := range bz.Nodes {
		l := livello[bz.Nodes[i].Key]
		bz.Nodes[i].PosX = l * 400
		bz.Nodes[i].PosY = righe[l] * 200
		righe[l]++
	}
}

// avvisi sono le note per chi rivede la bozza valida.
func avvisi(bz *Bozza) []string {
	var out []string
	if bz.Cron != "" {
		out = append(out, "Il trigger cron "+bz.Cron+" non è creato con la bozza: aggiungilo dal pannello Trigger dopo il salvataggio.")
	}
	for _, n := range bz.Nodes {
		if strings.Contains(string(n.Config), "_env\"") {
			out = append(out, "Le variabili d'ambiente dei segreti (campi *_env) devono esistere sull'host prima del run.")
			break
		}
	}
	return out
}
