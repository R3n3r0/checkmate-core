package detectengine

import (
	"strings"

	"go-va-continous-scanner/plugins/webmatch"
)

// Valuta applica il ruleset a una risposta e ritorna gli esiti (le regole che
// hanno combaciato), nell'ordine del ruleset. Il corpo si abbassa una volta
// sola: il pre-filtro a parole gira su molte regole.
func (m *Motore) Valuta(r Risposta) []Esito {
	corpoMin := strings.ToLower(string(r.Corpo))
	var out []Esito
	for _, rc := range m.regole {
		if len(rc.Stato) > 0 && !contieneInt(rc.Stato, r.Stato) {
			continue
		}
		if len(rc.Parole) > 0 && !webmatch.Prefiltro(corpoMin, rc.Parole) {
			continue
		}
		prove := map[string]any{}
		versione := ""
		ok := true
		for _, mc := range rc.match {
			combacia, v, ev := valutaMatch(mc, r, corpoMin)
			if mc.Nega {
				combacia, v, ev = !combacia, "", nil
			}
			if !combacia {
				ok = false
				break
			}
			if v != "" && versione == "" {
				versione = v
			}
			for k, val := range ev {
				prove[k] = val
			}
		}
		if !ok {
			continue
		}
		e := Esito{RegolaID: rc.ID, Versione: versione}
		if len(prove) > 0 {
			e.Prove = prove
		}
		out = append(out, e)
	}
	return out
}

// valutaMatch valuta una condizione; ritorna se combacia, la versione even-
// tuale e le prove (per gli header, nome e valore che ha combaciato).
func valutaMatch(mc matchCompilato, r Risposta, corpoMin string) (bool, string, map[string]any) {
	switch mc.Dove {
	case "corpo":
		ok, v := provaTesto(mc, string(r.Corpo), corpoMin)
		return ok, v, nil
	case "header":
		for _, val := range r.Header.Values(mc.Header) {
			if ok, v := provaTesto(mc, val, strings.ToLower(val)); ok {
				return true, v, map[string]any{"header:" + strings.ToLower(mc.Header): tronca(val, 200)}
			}
		}
	}
	return false, "", nil
}

// provaTesto applica una regex (sul testo originale) o le parole (sul testo
// gia' minuscolo) a un singolo testo.
func provaTesto(mc matchCompilato, testo, testoMin string) (bool, string) {
	if mc.re != nil {
		sm := mc.re.FindStringSubmatch(testo)
		if sm == nil {
			return false, ""
		}
		if mc.Versione {
			return true, webmatch.Versione(sm)
		}
		return true, ""
	}
	if mc.Tutte {
		for _, p := range mc.Parole {
			if !strings.Contains(testoMin, strings.ToLower(p)) {
				return false, ""
			}
		}
		return true, ""
	}
	for _, p := range mc.Parole {
		if strings.Contains(testoMin, strings.ToLower(p)) {
			return true, ""
		}
	}
	return false, ""
}

func contieneInt(l []int, v int) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
