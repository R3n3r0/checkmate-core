package pluginhost

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"go-va-continous-scanner/plugincontract"
)

// Limiti dei testi di un esempio: il manifest arriva da un plugin che può non
// essere fidato e finisce in ogni risposta di GET /api/plugins.
const (
	maxExampleTitle       = 200
	maxExampleDescription = 2000
	maxExampleChain       = 20
	maxChainItem          = 64
)

// truncateUTF8 taglia s a max byte senza spezzare un carattere multibyte.
func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	n := max
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// isJSONObject indica se raw è un oggetto JSON valido.
func isJSONObject(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '{' {
		return false
	}
	var v map[string]json.RawMessage
	return json.Unmarshal(t, &v) == nil
}

// SanitizeManifest applica i limiti di plugincontract a esempi e descrizione
// estesa: scarta gli esempi senza titolo, con una config che non è un oggetto
// JSON o oltre MaxExampleBytes, tiene i primi MaxExamples, accorcia titolo,
// descrizione e catena, tronca Details a MaxDetailsBytes, tiene in Context
// solo i contesti che l'host conosce (una volta ciascuno) e in Effects solo
// gli effetti noti (vedi effettiNoti). Il resto del manifest resta com'è.
func SanitizeManifest(m plugincontract.Manifest) plugincontract.Manifest {
	m.Details = truncateUTF8(m.Details, plugincontract.MaxDetailsBytes)
	m.Context = contestiNoti(m.Context)
	m.Effects = effettiNoti(m.Effects)
	if len(m.Examples) == 0 {
		m.Examples = nil
		return m
	}
	out := make([]plugincontract.Example, 0, min(len(m.Examples), plugincontract.MaxExamples))
	for _, ex := range m.Examples {
		if len(out) == plugincontract.MaxExamples {
			break
		}
		ex.Title = truncateUTF8(strings.TrimSpace(ex.Title), maxExampleTitle)
		if ex.Title == "" {
			continue
		}
		ex.Description = truncateUTF8(ex.Description, maxExampleDescription)
		if len(ex.Config) > 0 {
			if len(ex.Config) > plugincontract.MaxExampleBytes || !isJSONObject(ex.Config) {
				continue
			}
		}
		var chain []string
		for _, c := range ex.Chain {
			if len(chain) == maxExampleChain {
				break
			}
			if c = truncateUTF8(strings.TrimSpace(c), maxChainItem); c != "" {
				chain = append(chain, c)
			}
		}
		ex.Chain = chain
		out = append(out, ex)
	}
	if len(out) == 0 {
		out = nil
	}
	m.Examples = out
	return m
}

// contestiNoti filtra Manifest.Context: un contesto sconosciuto (di un host
// più nuovo, o una stringa qualunque) non arriva alla console né all'engine.
func contestiNoti(cs []string) []string {
	var out []string
	visto := map[string]bool{}
	for _, c := range cs {
		switch c {
		case plugincontract.ContextAssetMeta:
			if !visto[c] {
				visto[c] = true
				out = append(out, c)
			}
		}
	}
	return out
}

// effettiNoti filtra Manifest.Effects: toglie gli effetti sconosciuti (di un
// host più nuovo, o una stringa qualunque) e i doppioni, tenendo l'ordine.
// "none" insieme ad altri effetti si scarta: un plugin che dichiara anche
// un effetto vero non è "senza effetti". Se non resta nulla il risultato è
// nil, e il plugin si tratta come se non avesse dichiarato (HasEffect
// applica il default prudente): un manifest di soli valori sconosciuti non
// ottiene meno controlli.
func effettiNoti(es []plugincontract.Effect) []plugincontract.Effect {
	var out []plugincontract.Effect
	visto := map[plugincontract.Effect]bool{}
	nessuno := false
	for _, e := range es {
		if !e.Known() || visto[e] {
			continue
		}
		visto[e] = true
		if e == plugincontract.EffectNone {
			nessuno = true
			continue
		}
		out = append(out, e)
	}
	if len(out) == 0 && nessuno {
		out = []plugincontract.Effect{plugincontract.EffectNone}
	}
	return out
}
