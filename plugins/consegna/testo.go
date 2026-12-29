package consegna

import (
	"encoding/base64"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Tronca limita s a n rune, aggiungendo "…" se ha tagliato. Non spezza mai
// una sequenza UTF-8.
func Tronca(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	if n == 1 {
		return "…"
	}
	return string(r[:n-1]) + "…"
}

// Pulisci rende s una riga sola di UTF-8 valido: i caratteri di controllo
// (a capo compresi) diventano spazi, gli spazi ripetuti si riducono a uno.
func Pulisci(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	spazio := false
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == '\u2028' || r == '\u2029' {
			if !spazio {
				b.WriteByte(' ')
			}
			spazio = true
			continue
		}
		spazio = false
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// PulisciMultiriga e' Pulisci che conserva gli a capo (normalizzati a \n) e
// le tabulazioni: per descrizioni e blocchi di evidenza.
func PulisciMultiriga(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r == '\r' || r == '\u2028' || r == '\u2029':
			b.WriteByte('\n')
		case unicode.IsControl(r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// Oscura sostituisce in s ogni occorrenza dei segreti (e della loro forma
// base64, che e' come viaggiano nelle autenticazioni Basic) con
// "[oscurato]". I segreti piu' corti di 4 caratteri si ignorano: oscurarli
// renderebbe illeggibile qualunque messaggio senza proteggere nulla.
func Oscura(s string, segreti ...string) string {
	for _, seg := range segreti {
		if len(seg) < 4 {
			continue
		}
		s = strings.ReplaceAll(s, seg, "[oscurato]")
		s = strings.ReplaceAll(s, base64.StdEncoding.EncodeToString([]byte(seg)), "[oscurato]")
	}
	return s
}

// MaxEstratto e' quanto di un corpo di risposta si riporta in un errore.
const MaxEstratto = 300

// Estratto riduce un corpo di risposta non fidato a una riga breve e
// leggibile, senza segreti: basta a diagnosticare un errore.
func Estratto(corpo []byte, segreti ...string) string {
	return Tronca(Oscura(Pulisci(string(corpo)), segreti...), MaxEstratto)
}

// --- Markdown ---------------------------------------------------------------

// specialiMarkdown sono i caratteri che CommonMark/GFM permettono di
// proteggere con una barra rovescia e che, lasciati com'erano, cambiano la
// resa: enfasi, link, immagini, codice, tabelle, HTML, intestazioni, elenchi.
const specialiMarkdown = "\\`*_{}[]()<>#+-.!|~&=:\"'$^"

// EscapeMarkdown rende s testo letterale in una riga Markdown: niente
// formattazione, link, immagini o HTML iniettati da un campo non fidato
// (un titolo che arriva da un banner, una chiave da un header HTTP). Gli a
// capo diventano spazi: per un testo su piu' righe c'e' EscapeMarkdownBlocco.
func EscapeMarkdown(s string) string {
	s = Pulisci(s)
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		if r < utf8.RuneSelf && strings.ContainsRune(specialiMarkdown, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// EscapeMarkdownBlocco e' EscapeMarkdown riga per riga, conservando gli a
// capo. Le righe vuote ripetute si riducono a una.
func EscapeMarkdownBlocco(s string) string {
	righe := strings.Split(PulisciMultiriga(s), "\n")
	out := make([]string, 0, len(righe))
	vuota := false
	for _, r := range righe {
		r = EscapeMarkdown(r)
		if r == "" {
			if vuota {
				continue
			}
			vuota = true
		} else {
			vuota = false
		}
		out = append(out, r)
	}
	return strings.Join(out, "\n")
}

// CodiceRecintato chiude s in un blocco di codice delimitato da backtick piu'
// lunghi di qualunque sequenza di backtick contenuta in s: il contenuto non
// puo' chiudere il blocco e tornare a essere Markdown.
func CodiceRecintato(s, linguaggio string) string {
	s = PulisciMultiriga(s)
	massimo, corrente := 0, 0
	for _, r := range s {
		if r == '`' {
			corrente++
			if corrente > massimo {
				massimo = corrente
			}
		} else {
			corrente = 0
		}
	}
	n := 3
	if massimo >= n {
		n = massimo + 1
	}
	recinto := strings.Repeat("`", n)
	linguaggio = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, linguaggio)
	return recinto + linguaggio + "\n" + s + "\n" + recinto
}

// NeutralizzaMenzioni inserisce uno spazio di larghezza zero dopo "@" e "#":
// su GitHub un "@utente" o un "#123" in un campo non fidato notificherebbe
// persone o collegherebbe issue a caso.
func NeutralizzaMenzioni(s string) string {
	s = strings.ReplaceAll(s, "@", "@\u200b")
	return strings.ReplaceAll(s, "#", "#\u200b")
}

// LinkSicuro dice se u e' una URL http(s) da presentare come link. Le altre
// (javascript:, data:, file:) restano testo.
func LinkSicuro(u string) bool {
	l := strings.ToLower(strings.TrimSpace(u))
	if !strings.HasPrefix(l, "https://") && !strings.HasPrefix(l, "http://") {
		return false
	}
	return !strings.ContainsAny(u, " \t\r\n<>\"`")
}
