package xform

import "strings"

// Confronta ordina due valori JSON e ritorna -1, 0 o 1. Due numeri si
// confrontano per valore (9 prima di 15.75, che come testo verrebbe prima),
// due gravità per rango (low prima di high), il resto come testo. In una
// lista mista vengono prima i numeri, poi le gravità, poi i testi: l'ordine
// resta totale, quindi sort non dipende dall'ordine di partenza.
func Confronta(a, b any) int {
	ca, xa, sa := classeOrdine(a)
	cb, xb, sb := classeOrdine(b)
	switch {
	case ca != cb:
		if ca < cb {
			return -1
		}
		return 1
	case ca == classeTesto:
		return strings.Compare(sa, sb)
	case xa < xb:
		return -1
	case xa > xb:
		return 1
	}
	return 0
}

// Classi di Confronta, nell'ordine in cui compaiono in una lista mista.
const (
	classeNumero = iota
	classeGravita
	classeTesto
)

// classeOrdine assegna a un valore la classe e la chiave di ordinamento.
func classeOrdine(v any) (int, float64, string) {
	if n, ok := comeNumero(v); ok {
		return classeNumero, n, ""
	}
	if s, ok := v.(string); ok {
		if r, ok := rangoGravita(s); ok {
			return classeGravita, float64(r), ""
		}
	}
	return classeTesto, 0, ToString(v)
}
