package secretmask

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// Maschera ritorna una forma non utilizzabile del segreto: il prefisso
// pubblico del token se e' noto (ghp_, AKIA, sk_live_...), altrimenti al
// massimo 4 caratteri iniziali e solo per i segreti lunghi almeno 16, poi
// sempre "****" e la lunghezza. Mai la parte finale: e' quella che molti
// strumenti mostrano, e insieme all'inizio ridurrebbe troppo l'entropia.
func Maschera(segreto string) string {
	s := Normalizza(segreto)
	n := utf8.RuneCountInString(s)
	if n == 0 {
		return ""
	}
	prefisso := ""
	for _, p := range prefissiNoti {
		if strings.HasPrefix(s, p) && n >= len(p)+minVisibile {
			prefisso = p
			break
		}
	}
	if prefisso == "" && n >= minVisibile {
		k := n / 8
		if k > maxPrefisso {
			k = maxPrefisso
		}
		prefisso = string([]rune(s)[:k])
	}
	if strings.ContainsAny(prefisso, "\r\n\t") {
		prefisso = ""
	}
	return prefisso + mascherato + "(" + strconv.Itoa(n) + ")"
}

// Redigi sostituisce in testo ogni occorrenza dei segreti con la loro
// maschera: serve per il contesto di una riga, un messaggio d'errore di un
// tool esterno, un estratto di risposta. I segreti piu' lunghi vengono
// sostituiti per primi, cosi' che un segreto che ne contiene un altro sparisca
// per intero. Valori sotto gli 8 caratteri sono ignorati: sostituirli
// romperebbe il testo senza proteggere nulla.
func Redigi(testo string, segreti ...string) string {
	ordinati := make([]string, 0, len(segreti))
	for _, s := range segreti {
		if s = Normalizza(s); len(s) >= 8 {
			ordinati = append(ordinati, s)
		}
	}
	for i := 1; i < len(ordinati); i++ {
		for j := i; j > 0 && len(ordinati[j]) > len(ordinati[j-1]); j-- {
			ordinati[j], ordinati[j-1] = ordinati[j-1], ordinati[j]
		}
	}
	for _, s := range ordinati {
		testo = strings.ReplaceAll(testo, s, Maschera(s))
	}
	return testo
}
