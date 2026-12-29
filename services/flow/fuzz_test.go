package flow

import (
	"encoding/json"
	"testing"
)

// chiavi raccoglie i percorsi delle chiavi di un JSON decodificato: la
// sostituzione cambia i valori, mai le chiavi.
func chiavi(v any, pre string, out map[string]bool) {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			out[pre+"/"+k] = true
			chiavi(e, pre+"/"+k, out)
		}
	case []any:
		for _, e := range t {
			chiavi(e, pre+"[]", out)
		}
	}
}

// FuzzSostituisciParametri: con qualunque config e qualunque valore, il
// risultato è JSON valido o un errore, e le chiavi non cambiano (un valore
// non può aggiungere campi alla config di un nodo). Un campo che è solo un
// segnaposto di un parametro facoltativo senza valore sparisce: per questo
// il controllo è sulle chiavi del risultato, che devono essere un
// sottoinsieme di quelle di partenza.
func FuzzSostituisciParametri(f *testing.F) {
	f.Add(`{"target":"{{params.host}}","url":"https://{{params.host}}/x"}`, "a.example")
	f.Add(`{"h":["{{params.host}}","b"],"n":{"k":"{{ params.host }}"}}`, `","admin":true,"x":"`)
	f.Add(`{"{{params.host}}":1}`, "chiave")
	f.Fuzz(func(t *testing.T, config, valore string) {
		var prima any
		if json.Unmarshal([]byte(config), &prima) != nil {
			return
		}
		out, err := SostituisciParametri(config, map[string]any{"host": valore})
		if err != nil {
			return
		}
		var dopo any
		if err := json.Unmarshal([]byte(out), &dopo); err != nil {
			t.Fatalf("risultato non JSON: %q -> %q", config, out)
		}
		kp, kd := map[string]bool{}, map[string]bool{}
		chiavi(prima, "", kp)
		chiavi(dopo, "", kd)
		for k := range kd {
			if !kp[k] {
				t.Fatalf("chiave nuova %q da %q con %q", k, config, valore)
			}
		}
	})
}

// FuzzHostScoperti: qualunque valore di una porta di scoperta dà al più
// max host, senza doppioni né vuoti.
func FuzzHostScoperti(f *testing.F) {
	f.Add(`["a.example","https://b.example/x",{"host":"c.example"}]`, 2)
	f.Add(`{"name":"x"}`, 10)
	f.Fuzz(func(t *testing.T, dati string, max int) {
		if max < 0 || max > 1000 {
			return
		}
		var v any
		if json.Unmarshal([]byte(dati), &v) != nil {
			return
		}
		out := HostScoperti(v, max)
		if len(out) > max {
			t.Fatalf("%d host oltre %d", len(out), max)
		}
		visti := map[string]bool{}
		for _, h := range out {
			if h == "" || visti[h] {
				t.Fatalf("host vuoto o doppio in %v", out)
			}
			visti[h] = true
		}
	})
}
