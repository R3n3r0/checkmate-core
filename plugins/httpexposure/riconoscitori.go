package main

import (
	"sort"
	"strconv"
	"strings"
)

func riconosciGitHEAD(r *Risposta) (bool, map[string]any) {
	if r.Status != 200 || len(r.Corpo) > 1024 {
		return false, nil
	}
	t := strings.TrimSpace(r.testo())
	if m := refGit.FindStringSubmatch(t); m != nil {
		return true, map[string]any{"ref": tronca(m[1], 100)}
	}
	if shaGit.MatchString(t) {
		return true, map[string]any{"detached": true}
	}
	return false, nil
}

// riconosciEnv accetta un testo in cui almeno meta' delle righe significative
// sono assegnamenti CHIAVE=valore. Dei valori non si tiene nulla.
func riconosciEnv(r *Risposta) (bool, map[string]any) {
	if r.Status != 200 || html(r) {
		return false, nil
	}
	var chiavi []string
	visti := map[string]bool{}
	significative, assegnamenti := 0, 0
	for _, riga := range strings.Split(r.testo(), "\n") {
		riga = strings.TrimSpace(riga)
		if riga == "" || strings.HasPrefix(riga, "#") {
			continue
		}
		significative++
		m := chiaveEnv.FindStringSubmatch(riga)
		if m == nil {
			continue
		}
		assegnamenti++
		if !visti[m[1]] {
			visti[m[1]] = true
			chiavi = append(chiavi, m[1])
		}
	}
	if assegnamenti == 0 || assegnamenti*2 < significative {
		return false, nil
	}
	totale := len(chiavi)
	if len(chiavi) > maxChiavi {
		chiavi = chiavi[:maxChiavi]
	}
	return true, map[string]any{"keys": chiavi, "keys_total": totale, "values_redacted": true}
}

func riconosciSVN(r *Risposta) (bool, map[string]any) {
	if r.Status != 200 || html(r) {
		return false, nil
	}
	righe := strings.Split(strings.ReplaceAll(r.testo(), "\r\n", "\n"), "\n")
	formato, err := strconv.Atoi(strings.TrimSpace(righe[0]))
	if err != nil || formato < 1 || formato > 99 {
		return false, nil
	}
	// Dalla 1.7 il file contiene solo il numero di formato; prima, il numero
	// e poi la voce della directory ("dir" alla terza riga).
	soloNumero := strings.TrimSpace(r.testo()) == strings.TrimSpace(righe[0])
	if !soloNumero && !(len(righe) > 2 && strings.TrimSpace(righe[2]) == "dir") {
		return false, nil
	}
	return true, map[string]any{"format": formato}
}

// binario riconosce, da una risposta a HEAD, un file scaricabile: status 200,
// un tipo fra quelli attesi e una lunghezza non nulla.
func binario(testoAmmesso bool, tipi ...string) func(r *Risposta) (bool, map[string]any) {
	return func(r *Risposta) (bool, map[string]any) {
		if r.Status != 200 || r.Lunghezza == 0 {
			return false, nil
		}
		ct := tipoMedia(r)
		if ct == "text/plain" && !testoAmmesso {
			return false, nil
		}
		ok := false
		for _, t := range tipi {
			if ct == t {
				ok = true
				break
			}
		}
		if !ok {
			return false, nil
		}
		ev := map[string]any{"content_type": ct}
		if r.Lunghezza > 0 {
			ev["content_length"] = r.Lunghezza
		}
		return true, ev
	}
}

func riconosciConfigJSON(r *Risposta) (bool, map[string]any) {
	m, ok := oggettoJSON(r)
	if !ok || len(m) == 0 {
		return false, nil
	}
	var sens []string
	cercaSensibili(m, "", 0, &sens)
	sort.Strings(sens)
	if len(sens) > 20 {
		sens = sens[:20]
	}
	ev := map[string]any{"keys": chiaviOrdinate(m, 30)}
	if len(sens) > 0 {
		ev["sensitive_keys"] = sens
	}
	return true, ev
}

func cercaSensibili(v any, prefisso string, prof int, out *[]string) {
	if prof > 5 || len(*out) >= 100 {
		return
	}
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	for k, sotto := range m {
		percorso := tronca(k, 64)
		if prefisso != "" {
			percorso = prefisso + "." + percorso
		}
		if sensibile.MatchString(k) {
			*out = append(*out, tronca(percorso, maxLunghezzaVoc))
		}
		cercaSensibili(sotto, percorso, prof+1, out)
	}
}

func riconosciSpecifica(r *Risposta) (bool, map[string]any) {
	if r.Status != 200 {
		return false, nil
	}
	if m, ok := oggettoJSON(r); ok {
		var versione string
		for _, k := range []string{"openapi", "swagger"} {
			if v, ok := m[k].(string); ok {
				versione = k + " " + tronca(v, 20)
			}
		}
		_, haPath := m["paths"]
		_, haInfo := m["info"]
		if versione == "" || !(haPath || haInfo) {
			return false, nil
		}
		ev := map[string]any{"spec": versione}
		if p, ok := m["paths"].(map[string]any); ok {
			ev["paths"] = len(p)
		}
		return true, ev
	}
	// /api-docs puo' essere la pagina di Swagger UI.
	if html(r) && strings.Contains(strings.ToLower(r.testo()), "swagger-ui") {
		return true, map[string]any{"spec": "swagger-ui"}
	}
	return false, nil
}
