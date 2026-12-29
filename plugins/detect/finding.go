package main

import (
	"encoding/json"
	"net/http"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/detectengine"
)

// rispostaJSON e' la forma della porta responses (plugins/httpresp.Risposta):
// gli stessi campi sia che il dato arrivi come mappa JSON (da un fetcher
// subprocess, round-trip su stdio) sia come struct nativa (da un fetcher .so
// in-process, che non passa da JSON).
type rispostaJSON struct {
	URL     string              `json:"url"`
	Stato   int                 `json:"status"`
	Headers map[string][]string `json:"headers"`
	Corpo   string              `json:"body"`
}

// normalizzaRisposte porta il valore della porta responses in una lista di
// elementi, qualunque sia la sua forma concreta: []any o mappa (dai fetcher
// subprocess, round-trip su stdio) e tipi nativi come []httpresp.Risposta (da
// un fetcher .so in-process, che non passa da JSON). Senza questa normalizzazione
// uno switch sui soli []any/map scarterebbe tutta la catena in-process.
func normalizzaRisposte(v any) []any {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		return t
	case map[string]any:
		return []any{t}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var lista []any
	if json.Unmarshal(b, &lista) == nil {
		return lista
	}
	var uno any
	if json.Unmarshal(b, &uno) == nil {
		return []any{uno}
	}
	return nil
}

// rispostaDa ricostruisce una Risposta dell'engine da un elemento della porta
// responses. Normalizza con un round-trip JSON, cosi' accetta allo stesso modo
// la mappa (fetcher subprocess) e la struct (fetcher .so in-process): senza
// questo, una catena tutta in-process darebbe a detect dei tipi nativi che un
// type-assert sulla mappa non riconosce, e detect non emetterebbe nulla.
// Ritorna anche la URL, che diventa l'asset del finding. ok=false se
// l'elemento non e' usabile.
func rispostaDa(v any) (url string, r detectengine.Risposta, ok bool) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", r, false
	}
	var rj rispostaJSON
	if err := json.Unmarshal(b, &rj); err != nil || rj.URL == "" {
		return "", r, false
	}
	r.Stato = rj.Stato
	r.Corpo = []byte(rj.Corpo)
	if len(rj.Headers) > 0 {
		h := make(http.Header, len(rj.Headers))
		for nome, valori := range rj.Headers {
			for _, val := range valori {
				h.Add(nome, val)
			}
		}
		r.Header = h
	}
	return rj.URL, r, true
}

// findingDa trasforma un esito in un finding, con i dettagli della regola.
// L'asset e' la URL della risposta; la Key e' l'ID della regola, stabile.
func findingDa(m *detectengine.Motore, url string, e detectengine.Esito) (plugincontract.Finding, bool) {
	reg, ok := m.Dettagli(e.RegolaID)
	if !ok {
		return plugincontract.Finding{}, false
	}
	prove := map[string]any{"ruleset": detectengine.VersioneRuleset}
	for k, v := range e.Prove {
		prove[k] = v
	}
	if e.Versione != "" {
		prove["version"] = e.Versione
	}
	f := plugincontract.Finding{
		Asset:      url,
		Kind:       reg.Kind,
		Key:        reg.ID,
		Severity:   reg.Gravita,
		Title:      reg.Titolo,
		Detail:     reg.Dettaglio,
		Evidence:   prove,
		References: reg.Riferimenti,
	}
	if !f.Normalize() {
		return plugincontract.Finding{}, false
	}
	return f, true
}
