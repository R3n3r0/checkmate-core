package policystore

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"go-va-continous-scanner/services/policy"
)

// validaAmbiti controlla i bersagli di un ambito autorizzato: da 1 a
// MaxAmbiti voci, ciascuna valida per policy.OpzioniPerimetro (niente "*",
// reti al massimo /16 in IPv4 e /112 in IPv6, nomi validi, niente indirizzi
// link-local, multicast o non specificati). Le ritorna nella forma
// normalizzata (Modello.String), senza doppioni e in ordine.
func validaAmbiti(voci []string) ([]string, error) {
	var out []string
	for _, v := range voci {
		m, err := policy.ParseModello(v, policy.OpzioniPerimetro)
		if err != nil {
			return nil, fmt.Errorf("%w: targets: %v", ErrNonValido, err)
		}
		out = append(out, m.String())
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 || len(out) > MaxAmbiti {
		return nil, fmt.Errorf("%w: una regola \"consenti\" vuole da 1 a %d targets (host, *.dominio, IP o reti fino a /16)", ErrNonValido, MaxAmbiti)
	}
	return out, nil
}

// validaFinestre controlla le finestre temporali: al massimo MaxFinestre,
// ciascuna valida per policy.ParseFinestra (fuso compreso, che deve
// esistere). Le ritorna nel testo canonico, senza doppioni e nell'ordine
// dato: è quello in cui il motivo le elenca.
func validaFinestre(voci []string) ([]string, error) {
	var out []string
	for _, v := range voci {
		f, err := policy.ParseFinestra(v)
		if err != nil {
			return nil, fmt.Errorf("%w: windows: %v", ErrNonValido, err)
		}
		if c := f.String(); !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	if len(out) > MaxFinestre {
		return nil, fmt.Errorf("%w: windows al massimo %d finestre", ErrNonValido, MaxFinestre)
	}
	return out, nil
}

// inOrdine controlla che i valori siano fra quelli noti e li ritorna senza
// doppioni, nell'ordine di noti.
func inOrdine(campo string, valori, noti []string) ([]string, error) {
	visti := map[string]bool{}
	for _, v := range valori {
		v = strings.TrimSpace(v)
		if !slices.Contains(noti, v) {
			return nil, fmt.Errorf("%w: %s: %q non è fra quelli ammessi (%s)", ErrNonValido, campo, v, strings.Join(noti, ", "))
		}
		visti[v] = true
	}
	var out []string
	for _, n := range noti {
		if visti[n] {
			out = append(out, n)
		}
	}
	return out, nil
}

// haControllo dice se s ha caratteri di controllo (a capo compresi), di
// formato (override bidi, larghezza zero) o separatori di riga e paragrafo:
// nome e descrizione finiscono nel motivo di un rifiuto, che sta su una
// riga nei log e nella console, e non devono poterlo capovolgere o
// spezzare.
func haControllo(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	})
}

// clip taglia s a n byte senza spezzare un carattere.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
