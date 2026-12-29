package main

import (
	"regexp"
	"strconv"
	"strings"
)

// --- versioni ---

// Versione e' una versione letta come numeri, con l'eventuale suffisso.
type Versione struct {
	Num []int
	// Pre dice se e' una pre-release (rc, beta, SNAPSHOT...).
	Pre bool
	Txt string
}

var (
	reVersione = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?([-+._]?[0-9A-Za-z.+-]*)?$`)
	rePre      = regexp.MustCompile(`(?i)(alpha|beta|rc|cr|milestone|snapshot|dev|pre|preview|^[-.]?a\d|^[-.]?b\d|^[-.]?m\d)`)
)

// LeggiVersione interpreta una versione semver, PEP 440 o Maven nei casi
// comuni. ok false per tutto il resto (intervalli, riferimenti git).
func LeggiVersione(s string) (Versione, bool) {
	s = strings.TrimSpace(s)
	m := reVersione.FindStringSubmatch(s)
	if m == nil {
		return Versione{}, false
	}
	v := Versione{Txt: s}
	for _, x := range m[1:5] {
		if x == "" {
			break
		}
		n, err := strconv.Atoi(x)
		if err != nil || n > 1<<30 {
			return Versione{}, false
		}
		v.Num = append(v.Num, n)
	}
	if suf := m[5]; suf != "" && !strings.HasPrefix(suf, "+") {
		v.Pre = rePre.MatchString(suf)
	}
	return v, true
}

// Confronta ritorna -1, 0, 1 confrontando i numeri (gli assenti valgono 0).
func Confronta(a, b Versione) int {
	for i := 0; i < max(len(a.Num), len(b.Num)); i++ {
		x, y := 0, 0
		if i < len(a.Num) {
			x = a.Num[i]
		}
		if i < len(b.Num) {
			y = b.Num[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// StessoRamo dice se il passaggio da a a b e' una patch o una minor: stessa
// major, e con la major 0 anche la stessa minor (in semver la 0.x non
// promette compatibilita').
func StessoRamo(a, b Versione) bool {
	num := func(v Versione, i int) int {
		if i < len(v.Num) {
			return v.Num[i]
		}
		return 0
	}
	if num(a, 0) != num(b, 0) {
		return false
	}
	return num(a, 0) != 0 || num(a, 1) == num(b, 1)
}

// Bersaglio sceglie la versione a cui portare il pacchetto: per ogni
// vulnerabilita' la correzione piu' bassa sopra la versione attuale e nello
// stesso ramo, poi la piu' alta fra queste. Le vulnerabilita' senza una
// correzione cosi' restano in nonRisolte.
func Bersaglio(attuale string, correzioni map[string][]string) (string, []string, []string) {
	cur, ok := LeggiVersione(attuale)
	if !ok {
		return "", nil, nil
	}
	var meglio *Versione
	var risolte, nonRisolte []string
	for id, fix := range correzioni {
		var scelta *Versione
		for _, f := range fix {
			v, ok := LeggiVersione(f)
			if !ok || v.Pre || Confronta(v, cur) <= 0 || !StessoRamo(cur, v) {
				continue
			}
			if scelta == nil || Confronta(v, *scelta) < 0 {
				c := v
				scelta = &c
			}
		}
		if scelta == nil {
			nonRisolte = append(nonRisolte, id)
			continue
		}
		risolte = append(risolte, id)
		if meglio == nil || Confronta(*scelta, *meglio) > 0 {
			meglio = scelta
		}
	}
	if meglio == nil {
		return "", nil, nonRisolte
	}
	return strings.TrimPrefix(meglio.Txt, "v"), risolte, nonRisolte
}
