package main

import (
	"regexp"
	"strconv"
	"strings"
)

// --- rpm ---

// spezzaRPM divide [epoca:]versione-release. Senza epoca vale 0.
func spezzaRPM(v string) (int, string, string, bool) {
	v = strings.TrimSpace(v)
	epoca := 0
	conEpoca := false
	if i := strings.IndexByte(v, ':'); i > 0 {
		if n, err := strconv.Atoi(v[:i]); err == nil && n >= 0 {
			epoca, conEpoca, v = n, true, v[i+1:]
		}
	}
	ver, rel := v, ""
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		ver, rel = v[:i], v[i+1:]
	}
	return epoca, ver, rel, conEpoca
}

func alfanumerico(c byte) bool {
	return cifra(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// rpmvercmp e' il confronto di rpm fra due versioni o due release, con la
// tilde (prima di tutto) e il caret (dopo la fine, prima di ogni altra cosa).
func rpmvercmp(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !alfanumerico(a[i]) && a[i] != '~' && a[i] != '^' {
			i++
		}
		for j < len(b) && !alfanumerico(b[j]) && b[j] != '~' && b[j] != '^' {
			j++
		}
		// Tilde: la versione che ce l'ha e' piu' vecchia.
		ta, tb := i < len(a) && a[i] == '~', j < len(b) && b[j] == '~'
		if ta || tb {
			if !ta {
				return 1
			}
			if !tb {
				return -1
			}
			i++
			j++
			continue
		}
		// Caret: piu' nuova della fine della stringa, piu' vecchia di tutto il resto.
		ka, kb := i < len(a) && a[i] == '^', j < len(b) && b[j] == '^'
		if ka || kb {
			switch {
			case i >= len(a):
				return -1
			case j >= len(b):
				return 1
			case !ka:
				return 1
			case !kb:
				return -1
			}
			i++
			j++
			continue
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		si, sj := i, j
		numerico := cifra(a[i])
		if numerico {
			for i < len(a) && cifra(a[i]) {
				i++
			}
			for j < len(b) && cifra(b[j]) {
				j++
			}
		} else {
			for i < len(a) && alfanumerico(a[i]) && !cifra(a[i]) {
				i++
			}
			for j < len(b) && alfanumerico(b[j]) && !cifra(b[j]) {
				j++
			}
		}
		x, y := a[si:i], b[sj:j]
		if y == "" {
			// Tipi diversi: un segmento numerico e' piu' nuovo di uno alfabetico.
			if numerico {
				return 1
			}
			return -1
		}
		if numerico {
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(x) != len(y) {
				if len(x) > len(y) {
					return 1
				}
				return -1
			}
		}
		if c := strings.Compare(x, y); c != 0 {
			return c
		}
	}
	ra, rb := len(a)-i, len(b)-j
	switch {
	case ra == 0 && rb == 0:
		return 0
	case ra == 0:
		return -1
	case rb == 0:
		return 1
	}
	return 0
}

// ConfrontaRPM confronta due EVR. eredita come in ConfrontaDpkg: la
// versione del sorgente letta dal nome dell'SRPM non ha l'epoca.
func ConfrontaRPM(a, b string, eredita bool) int {
	ea, va, ra, ca := spezzaRPM(a)
	eb, vb, rb, _ := spezzaRPM(b)
	if eredita && !ca {
		ea = eb
	}
	if ea != eb {
		return segno(ea - eb)
	}
	if c := rpmvercmp(va, vb); c != 0 {
		return c
	}
	if ra == "" || rb == "" {
		// Una release mancante non decide: rpm fa lo stesso.
		return 0
	}
	return rpmvercmp(ra, rb)
}

// regexFlusso trova il dist tag di una release Red Hat: el9 o el9_4.
var regexFlusso = regexp.MustCompile(`\.el(\d+)(_\d+)?`)

// flussoRPM ritorna il dist tag di una versione ("el9", "el9_4"), vuoto se
// non ne ha uno.
func flussoRPM(v string) string {
	_, _, rel, _ := spezzaRPM(v)
	m := regexFlusso.FindStringSubmatch("." + rel)
	if m == nil {
		return ""
	}
	return "el" + m[1] + m[2]
}

// epocaDi dice se la versione ha un'epoca esplicita diversa da zero.
func epocaDi(v string) bool {
	e, _, _, ok := spezzaDpkg(v)
	return ok && e != 0
}
