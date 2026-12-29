package pluginhost

import (
	"bufio"
	"errors"
	"fmt"
	"go-va-continous-scanner/logger"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// readMessage legge una riga (fino a '\n' incluso) senza superare maxBytes.
// Oltre il tetto ritorna ErrMessageTooLarge senza aver accumulato il resto:
// la memoria usata resta limitata qualunque cosa scriva il plugin.
func readMessage(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(buf)+len(chunk) > maxBytes {
			return nil, fmt.Errorf("%w (%d byte)", ErrMessageTooLarge, maxBytes)
		}
		buf = append(buf, chunk...)
		if err == nil {
			return buf, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

// forwardStderr inoltra lo stderr del plugin ai log, una riga alla volta.
// Continua a leggere fino alla chiusura della pipe qualunque cosa arrivi: se
// smettesse, la pipe si riempirebbe e il plugin resterebbe bloccato alla
// prossima scrittura su stderr. Le righe troppo lunghe vengono troncate e i
// caratteri di controllo neutralizzati, perché un plugin non possa falsificare
// righe di log dell'host.
func forwardStderr(path string, pipe io.Reader) {
	br := bufio.NewReaderSize(pipe, maxStderrLine)
	for {
		chunk, err := br.ReadSlice('\n')
		if len(chunk) > 0 {
			line := string(chunk)
			if errors.Is(err, bufio.ErrBufferFull) {
				// Riga oltre il limite: si logga l'inizio e si scarta il resto
				// fino al prossimo a capo.
				line += " …[troncata]"
				for errors.Is(err, bufio.ErrBufferFull) {
					_, err = br.ReadSlice('\n')
				}
			}
			line = strings.TrimRight(line, "\r\n")
			if line != "" {
				logger.LogInfo(fmt.Sprintf("[plugin %s] %s", path, sanitizeLog(line)))
			}
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return
		}
	}
}

// sanitizeLog rende innocuo un testo prodotto dal plugin prima di scriverlo
// nei log: i caratteri di controllo (a capo, ritorno carrello, sequenze ANSI)
// e quelli di formattazione bidirezionale vengono resi visibili come escape,
// i byte UTF-8 non validi sostituiti. Così un plugin non può iniettare righe
// che sembrino scritte dall'host né manipolare il terminale di chi legge.
func sanitizeLog(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, c := range s {
		switch {
		case c == '\t':
			b.WriteRune(c)
		case c == utf8.RuneError:
			b.WriteRune('�')
		case unicode.IsControl(c) || unicode.Is(unicode.Bidi_Control, c) || c == ' ' || c == ' ':
			if c <= 0xFF {
				fmt.Fprintf(&b, `\x%02x`, c)
			} else {
				fmt.Fprintf(&b, `\u%04x`, c)
			}
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}
