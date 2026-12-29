package conoscenza

import (
	"regexp"
	"strings"
	"unicode"
)

// --- sanitizzazione -----------------------------------------------------

// Pattern di segreti da redarre dal testo prima di indicizzarlo. Non mira alla
// completezza (il testo è contesto, non la fonte di verità): toglie le forme
// più comuni di credenziale così che nessun valore di segreto finisca
// nell'indice né, di riflesso, verso l'endpoint di embeddings.
var (
	// chiave: valore in stile "api_key = ...", "password: ...", "token=...".
	reCoppiaSegreto = regexp.MustCompile(`(?i)\b(api[_-]?key|apikey|authorization|auth|bearer|token|password|passwd|pwd|secret|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*(?:bearer\s+|basic\s+|token\s+)?\S+`)
	// Token riconoscibili: AKIA… (AWS), sk-… (OpenAI), ghp_/gho_… (GitHub),
	// xox…-… (Slack), eyJ… (JWT).
	reTokenNoti = regexp.MustCompile(`\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{10,}|gh[opsur]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`)
	// Blocchi PEM (chiavi private).
	rePEM = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
)

// redatto sostituisce un valore di segreto riconosciuto.
const redatto = "[redatto]"

// Sanitizza prepara un testo per l'indicizzazione: redige i segreti
// riconoscibili, toglie i caratteri di controllo, comprime gli spazi e tronca
// a maxTestoIndicizzato rune. È puro e deterministico.
func Sanitizza(testo string) string {
	testo = rePEM.ReplaceAllString(testo, redatto)
	testo = reCoppiaSegreto.ReplaceAllStringFunc(testo, func(m string) string {
		i := strings.IndexAny(m, ":=")
		if i < 0 {
			return redatto
		}
		return m[:i+1] + " " + redatto
	})
	testo = reTokenNoti.ReplaceAllString(testo, redatto)

	// Caratteri di controllo → spazio; poi si comprimono gli spazi.
	var b strings.Builder
	b.Grow(len(testo))
	spazioInSospeso := false
	for _, r := range testo {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			spazioInSospeso = true
			continue
		}
		if spazioInSospeso && b.Len() > 0 {
			b.WriteByte(' ')
		}
		spazioInSospeso = false
		b.WriteRune(r)
	}
	out := b.String()
	if r := []rune(out); len(r) > maxTestoIndicizzato {
		out = strings.TrimRight(string(r[:maxTestoIndicizzato]), " ") + "…"
	}
	return out
}
