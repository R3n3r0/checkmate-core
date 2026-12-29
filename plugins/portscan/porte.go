package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// maxPorte limita quante porte si possono chiedere in una sola esecuzione. Non
// e' una politica di sicurezza — e' l'intero spazio TCP: oltre, la richiesta e'
// sicuramente un errore di configurazione.
const maxPorte = 65535

// insiemi da' un nome alle liste di porte che si scansionano piu' spesso, per
// non doverle riscrivere a mano ogni volta.
var insiemi = map[string][]int{
	"web": {80, 443, 8080, 8443, 8000, 8888},
	"db":  {1433, 1521, 3306, 5432, 6379, 9200, 27017},
	"top20": {21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
		993, 995, 1723, 3306, 3389, 5900, 8080},
	"top100": {7, 20, 21, 22, 23, 25, 26, 53, 67, 68, 69, 80, 81, 88, 106, 110, 111,
		113, 119, 123, 135, 137, 138, 139, 143, 161, 179, 199, 389, 427, 443, 444,
		445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993,
		995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1521, 1720, 1723, 1755, 1900,
		2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009,
		5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6379,
		6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200, 9999, 10000},
}

// ParsePorte interpreta la specifica delle porte: numeri, intervalli e nomi di
// insieme, in qualunque combinazione. Il risultato e' ordinato e senza
// duplicati, cosi' "top20,22,20-25" non scansiona la 22 tre volte.
func ParsePorte(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		spec = "top20"
	}
	visto := map[int]bool{}
	var out []int
	aggiungi := func(p int) error {
		if p < 1 || p > 65535 {
			return fmt.Errorf("porta %d fuori intervallo (1-65535)", p)
		}
		if !visto[p] {
			visto[p] = true
			out = append(out, p)
		}
		return nil
	}

	for _, pezzo := range strings.Split(spec, ",") {
		pezzo = strings.TrimSpace(pezzo)
		if pezzo == "" {
			continue
		}
		if set, ok := insiemi[strings.ToLower(pezzo)]; ok {
			for _, p := range set {
				if err := aggiungi(p); err != nil {
					return nil, err
				}
			}
			continue
		}
		if da, a, trovato := strings.Cut(pezzo, "-"); trovato {
			d, err1 := strconv.Atoi(strings.TrimSpace(da))
			b, err2 := strconv.Atoi(strings.TrimSpace(a))
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("intervallo non valido: %q", pezzo)
			}
			if d > b {
				d, b = b, d
			}
			if b-d+1 > maxPorte {
				return nil, fmt.Errorf("intervallo troppo ampio: %q", pezzo)
			}
			for p := d; p <= b; p++ {
				if err := aggiungi(p); err != nil {
					return nil, err
				}
			}
			continue
		}
		n, err := strconv.Atoi(pezzo)
		if err != nil {
			return nil, fmt.Errorf("porta non riconosciuta: %q (attesi numero, intervallo 8000-8100 o insieme: %s)",
				pezzo, strings.Join(nomiInsiemi(), ", "))
		}
		if err := aggiungi(n); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nessuna porta da scansionare")
	}
	if len(out) > maxPorte {
		return nil, fmt.Errorf("troppe porte: %d", len(out))
	}
	sort.Ints(out)
	return out, nil
}

func nomiInsiemi() []string {
	n := make([]string, 0, len(insiemi))
	for k := range insiemi {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

func unisci(porte []int) string {
	s := make([]string, len(porte))
	for i, p := range porte {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}
