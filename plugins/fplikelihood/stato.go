package main

import (
	"encoding/json"
	"sort"
	"strings"
)

// --- stato persistente ----------------------------------------------------

// maxStato e' il tetto allo stato salvato, sotto plugincontract.MaxStateBytes.
const maxStato = 200 << 10

type statoNodo struct {
	Versione int                `json:"v"`
	Cache    map[string]DatiCVE `json:"cache"`
}

// caricaStato mette nella cache del processo le voci dello stato del nodo
// che non ci sono gia' (o che sono piu' recenti).
func caricaStato(raw json.RawMessage) int {
	var s statoNodo
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil || s.Versione != 1 {
		return 0
	}
	muCache.Lock()
	defer muCache.Unlock()
	n := 0
	for k, d := range s.Cache {
		if !strings.Contains(k, "|") {
			continue
		}
		if v, ok := cache[k]; !ok || v.Letto < d.Letto {
			if len(cache) >= maxCacheVoci {
				break
			}
			cache[k] = d
			n++
		}
	}
	return n
}

// scriviStato salva le voci delle CVE di questo run, dalle piu' recenti,
// entro maxStato.
func scriviStato(chiavi []string) json.RawMessage {
	muCache.Lock()
	voci := map[string]DatiCVE{}
	for _, k := range chiavi {
		if d, ok := cache[k]; ok {
			voci[k] = d
		}
	}
	muCache.Unlock()
	ordine := make([]string, 0, len(voci))
	for k := range voci {
		ordine = append(ordine, k)
	}
	sort.Slice(ordine, func(i, j int) bool {
		a, b := voci[ordine[i]], voci[ordine[j]]
		if a.Letto != b.Letto {
			return a.Letto > b.Letto
		}
		return ordine[i] < ordine[j]
	})
	for {
		b, _ := json.Marshal(statoNodo{Versione: 1, Cache: voci})
		if len(b) <= maxStato || len(ordine) == 0 {
			return b
		}
		// Via un ottavo alla volta, dalle meno recenti.
		togli := max(1, len(ordine)/8)
		for _, k := range ordine[len(ordine)-togli:] {
			delete(voci, k)
		}
		ordine = ordine[:len(ordine)-togli]
	}
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// tronca taglia s a n caratteri (non byte), senza segni: i valori troncati
// sono campi delle fonti, non testo per le persone.
func tronca(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n])
}
