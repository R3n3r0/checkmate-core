package report

import (
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go-va-continous-scanner/model"
)

// NormalizeTitle ripulisce il titolo chiesto dal client: senza caratteri di
// controllo, al massimo MaxTitleRunes caratteri, DefaultTitle se vuoto.
func NormalizeTitle(s string) string {
	s = strings.TrimSpace(clean(s))
	if s == "" {
		return DefaultTitle
	}
	if utf8.RuneCountInString(s) > MaxTitleRunes {
		s = string([]rune(s)[:MaxTitleRunes])
	}
	return s
}

// clean rende il testo sicuro da stampare: UTF-8 valido e nessun carattere
// di controllo, tranne gli a capo. Tab e CR diventano spazi.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "�")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n':
			return r
		case r == '\t' || r == '\r':
			return ' '
		case unicode.IsControl(r), r == ' ', r == ' ':
			return -1
		case unicode.Is(unicode.Cf, r):
			// Caratteri di formato invisibili (bidi override, zero width):
			// in un report servono solo a nascondere o rigirare il testo.
			return -1
		}
		return r
	}, s)
}

// oneLine come clean, ma su una riga sola.
func oneLine(s string) string {
	return strings.Join(strings.Fields(clean(s)), " ")
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// evidenceText è l'evidence in JSON compatto, tagliata a MaxEvidenceBytes
// senza spezzare un carattere.
func evidenceText(ev map[string]any) (string, bool) {
	if len(ev) == 0 {
		return "", false
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return "", false
	}
	s := clean(string(b))
	if len(s) <= MaxEvidenceBytes {
		return s, false
	}
	n := MaxEvidenceBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], true
}

func statusLabel(s model.FindingStatus) string {
	switch s {
	case model.FindingOpen:
		return "aperto"
	case model.FindingResolved:
		return "risolto"
	}
	return string(s)
}
