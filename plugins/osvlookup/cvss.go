package main

import (
	"fmt"
	"math"
	"strings"
)

// PunteggioCVSS3 calcola il base score di un vettore CVSS v3.0/v3.1
// ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"). OSV riporta solo il
// vettore, non il numero: senza calcolarlo non si saprebbe la gravita'.
func PunteggioCVSS3(vettore string) (float64, error) {
	parti := strings.Split(strings.TrimSpace(vettore), "/")
	if len(parti) < 9 || (parti[0] != "CVSS:3.1" && parti[0] != "CVSS:3.0") {
		return 0, fmt.Errorf("non e' un vettore CVSS v3")
	}
	m := map[string]string{}
	for _, p := range parti[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok {
			return 0, fmt.Errorf("metrica malformata %q", p)
		}
		m[k] = v
	}
	pesi := map[string]map[string]float64{
		"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
		"AC": {"L": 0.77, "H": 0.44},
		"UI": {"N": 0.85, "R": 0.62},
		"C":  {"H": 0.56, "L": 0.22, "N": 0},
		"I":  {"H": 0.56, "L": 0.22, "N": 0},
		"A":  {"H": 0.56, "L": 0.22, "N": 0},
	}
	val := map[string]float64{}
	for k, tab := range pesi {
		w, ok := tab[m[k]]
		if !ok {
			return 0, fmt.Errorf("metrica %s mancante o non valida", k)
		}
		val[k] = w
	}
	cambiato := false
	switch m["S"] {
	case "U":
	case "C":
		cambiato = true
	default:
		return 0, fmt.Errorf("metrica S mancante o non valida")
	}
	var pr float64
	switch m["PR"] {
	case "N":
		pr = 0.85
	case "L":
		pr = 0.62
		if cambiato {
			pr = 0.68
		}
	case "H":
		pr = 0.27
		if cambiato {
			pr = 0.5
		}
	default:
		return 0, fmt.Errorf("metrica PR mancante o non valida")
	}

	iss := 1 - (1-val["C"])*(1-val["I"])*(1-val["A"])
	var impatto float64
	if cambiato {
		impatto = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impatto = 6.42 * iss
	}
	sfruttabilita := 8.22 * val["AV"] * val["AC"] * pr * val["UI"]
	if impatto <= 0 {
		return 0, nil
	}
	if cambiato {
		return arrotondaSu(math.Min(1.08*(impatto+sfruttabilita), 10)), nil
	}
	return arrotondaSu(math.Min(impatto+sfruttabilita, 10)), nil
}

// arrotondaSu e' il Roundup della specifica CVSS v3.1 (appendice A), che
// evita gli errori della virgola mobile.
func arrotondaSu(x float64) float64 {
	n := int64(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}
