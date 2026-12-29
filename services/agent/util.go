package agent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// comeJSON converte un valore in tipi JSON generici (map, slice, string...),
// così arriva uguale ai nodi .so, ai subprocess e al database.
func comeJSON(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

// reportDiRiserva è il report deterministico quando il modello non ne ha
// scritto uno.
func reportDiRiserva(tr *Traccia) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Report generato dal sistema (esito: %s): il modello non ha prodotto una sintesi.\n\n", tr.Stopped)
	fmt.Fprintf(&b, "Obiettivo: %s\nDestinazioni: %s\n\n", tr.Objective, strings.Join(tr.Targets, ", "))
	if len(tr.Steps) == 0 {
		b.WriteString("Nessuno strumento è stato chiamato.\n")
		return b.String()
	}
	b.WriteString("Chiamate agli strumenti:\n")
	for _, p := range tr.Steps {
		fmt.Fprintf(&b, "- %d. %s → %s (%s)", p.N, p.Tool, strings.Join(p.Targets, ", "), p.Status)
		if p.Findings > 0 {
			fmt.Fprintf(&b, ", %d finding", p.Findings)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// nomeTool ricava dal plugin ID un nome valido per i provider
// (^[a-zA-Z0-9_-]{1,64}$), univoco nel set.
var caratteriNonAmmessi = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

func nomeTool(pluginID string, usati map[string]bool) string {
	base := strings.Trim(caratteriNonAmmessi.ReplaceAllString(pluginID, "_"), "_")
	if base == "" {
		base = "tool"
	}
	if len(base) > 60 {
		base = base[:60]
	}
	nome := base
	for i := 2; usati[nome]; i++ {
		nome = fmt.Sprintf("%s_%d", base, i)
	}
	usati[nome] = true
	return nome
}

// nuovoNonce ritorna 16 byte casuali in esadecimale, come in llm-router.
func nuovoNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "dati"
	}
	return hex.EncodeToString(b[:])
}

// delimita racchiude un dato non fidato fra i delimitatori col nonce. Il
// dato è JSON: json.Marshal codifica < e >, quindi non può contenere un
// delimitatore di chiusura nemmeno indovinando il nonce.
func delimita(nonce, jsonDati string) string {
	return fmt.Sprintf("<dati_non_fidati id=%q>\n%s\n</dati_non_fidati id=%q>", nonce, jsonDati, nonce)
}

// datoJSON serializza un valore per il modello, troncandolo.
func datoJSON(v any, max int) string {
	b, err := json.Marshal(v)
	if err != nil {
		b, _ = json.Marshal(fmt.Sprint(v))
	}
	return tronca(string(b), max)
}

// tronca taglia s a max byte senza spezzare un carattere e lo dichiara. È
// deterministico: a parità di ingresso, stessa uscita.
func tronca(s string, max int) string {
	if len(s) <= max {
		return s
	}
	n := max
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + fmt.Sprintf("… [troncato: %d di %d byte]", n, len(s))
}
