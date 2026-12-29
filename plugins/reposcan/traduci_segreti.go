package main

import (
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/secretmask"
	"strings"
)

// candidato e' un segreto trovato, con le occorrenze nelle versioni.
type candidato struct {
	f      plugincontract.Finding
	riga   map[string]any
	inHead bool
	volte  int
}

// TraduciSegreti converte il report in finding code-secret. Lo stesso
// segreto nello stesso file, in HEAD e in versioni precedenti, e' un finding
// solo: prende la riga e il commit di HEAD se c'e', e la gravita' high; un
// segreto che resta solo nella storia e' medium (e' tolto dal codice, ma
// chi ha il repository lo legge ancora, finche' non viene revocato).
func TraduciSegreti(ris []RisultatoBL, m *Materializzato, asset string) Esito {
	var es Esito
	perChiave := map[string]*candidato{}
	var ordine []string
	for _, r := range ris {
		o, ok := m.Origini[relativo(m.Dir, r.File)]
		regola := strings.Trim(caratteriRule.ReplaceAllString(strings.ToLower(strings.TrimSpace(r.RuleID)), "-"), "-._")
		if len(regola) > 64 {
			regola = regola[:64]
		}
		segreto := secretmask.Normalizza(r.Secret)
		if segreto == "" {
			segreto = secretmask.Normalizza(r.Match)
		}
		if !ok || regola == "" || len(segreto) < 4 {
			es.Scartati++
			continue
		}
		key, err := secretmask.Chiave(regola, segreto, parteChiave(o.Percorso))
		if err != nil {
			es.Scartati++
			continue
		}
		c := perChiave[key]
		if c != nil {
			c.volte++
			if c.inHead || !o.InHead {
				continue
			}
		}
		f, riga := findingSegreto(r, o, regola, segreto, key, asset)
		if c == nil {
			c = &candidato{volte: 1}
			perChiave[key] = c
			ordine = append(ordine, key)
		}
		c.f, c.riga, c.inHead = f, riga, o.InHead
	}
	for _, k := range ordine {
		c := perChiave[k]
		c.f.Evidence["occurrences"] = c.volte
		es.Finding = append(es.Finding, c.f)
		es.Righe = append(es.Righe, c.riga)
	}
	return es
}

func findingSegreto(r RisultatoBL, o Origine, regola, segreto, key, asset string) (plugincontract.Finding, map[string]any) {
	ev := secretmask.Evidenza(rulesetBetterleaks, segreto)
	ev["rule"], ev["file"], ev["scanner"], ev["in_head"] = regola, o.Percorso, "betterleaks", o.InHead
	ev["commit"] = o.Commit
	if r.StartLine > 0 {
		ev["start_line"], ev["end_line"] = r.StartLine, max(r.EndLine, r.StartLine)
	}
	// La riga trovata aiuta a trovare il segreto: la si tiene con il
	// segreto mascherato, e solo se non vi compare piu'.
	if contesto := findingkit.Tronca(secretmask.Redigi(strings.TrimSpace(r.Match), segreto), 160); contesto != "" && !strings.Contains(contesto, segreto) {
		ev["context"] = contesto
	}
	descr := findingkit.Tronca(strings.TrimSpace(r.Description), 120)
	if descr == "" || strings.Contains(descr, segreto) {
		descr = regola
	}
	if d := strings.TrimSpace(r.Description); d != "" && !strings.Contains(d, segreto) {
		ev["description"] = findingkit.Tronca(d, 300)
	}
	sev := plugincontract.SeverityHigh
	titolo := fmt.Sprintf("Segreto nel codice: %s (%s)", descr, findingkit.Tronca(o.Percorso, 120))
	dettaglio := "Un segreto e' committato nel repository: chi legge il codice (o la sua storia) puo' usarlo. Revocarlo e ruotarlo presso il provider, poi toglierlo dal codice e dalla storia; un segreto rimosso solo dall'ultimo commit resta valido."
	if !o.InHead {
		sev = plugincontract.SeverityMedium
		titolo = fmt.Sprintf("Segreto nella storia del repository: %s (%s)", descr, findingkit.Tronca(o.Percorso, 120))
		dettaglio = "Il segreto non e' piu' nel codice attuale, ma resta in un commit recente: chi clona il repository lo legge ancora. Revocarlo e ruotarlo presso il provider; riscrivere la storia serve solo dopo la revoca."
	}
	f := plugincontract.Finding{
		Asset: asset, Kind: kindSegreto, Key: key, Severity: sev,
		Title: titolo, Detail: dettaglio, Evidence: ev,
	}
	riga := map[string]any{
		"kind": kindSegreto, "rule": regola, "file": o.Percorso, "line": r.StartLine,
		"severity": string(sev), "in_head": o.InHead, "title": descr, "masked": ev["masked"],
	}
	return f, riga
}
