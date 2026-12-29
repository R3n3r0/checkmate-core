package main

// Allegati dell'email. Il file arriva da un nodo a monte (findings-report)
// sulla porta attachment, in base64 dentro il JSON del flow: va trattato come
// dato non fidato. Si ammettono solo PDF, HTML, CSV, JSON (la SBOM di
// sbom-generate) e ZIP (il pacchetto di evidence-pack), al massimo
// MaxAllegato byte, e il nome si riduce a caratteri che nessun client di posta
// possa interpretare come percorso o come header.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime"
	"path"
	"strings"

	"go-va-continous-scanner/plugins/xform"
)

// PortaAllegato è l'ingresso del file da allegare.
const PortaAllegato = "attachment"

// MaxAllegato è la dimensione massima dell'allegato, decodificato.
const MaxAllegato = 10 << 20

// maxNomeAllegato è la lunghezza massima del nome del file, estensione compresa.
const maxNomeAllegato = 100

// tipiAllegato sono i tipi ammessi, con l'estensione che il nome deve avere.
var tipiAllegato = map[string]string{
	"application/pdf":  ".pdf",
	"text/html":        ".html",
	"text/csv":         ".csv",
	"application/json": ".json",
	"application/zip":  ".zip",
}

// allegato è un file validato, pronto per il messaggio.
type allegato struct {
	Nome string
	// Tipo è il content type senza parametri (application/pdf).
	Tipo  string
	Corpo []byte
}

// leggiAllegato valida il dato della porta attachment: un oggetto con
// base64, filename e content_type, come lo emette findings-report.
func leggiAllegato(v any) (*allegato, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("attachment: atteso un oggetto con base64, filename e content_type")
	}
	tipo, _, err := mime.ParseMediaType(xform.ToString(m["content_type"]))
	if err != nil {
		return nil, fmt.Errorf("attachment: content_type mancante o non valido")
	}
	tipo = strings.ToLower(tipo)
	est, ammesso := tipiAllegato[tipo]
	if !ammesso {
		return nil, fmt.Errorf("attachment: tipo %q non ammesso (solo application/pdf, text/html, text/csv, application/json, application/zip)", troncaTesto(tipo, 60))
	}
	b64 := strings.TrimSpace(xform.ToString(m["base64"]))
	if b64 == "" {
		return nil, fmt.Errorf("attachment: base64 vuoto")
	}
	// Prima della decodifica: un base64 enorme non deve diventare una
	// allocazione enorme.
	if base64.StdEncoding.DecodedLen(len(b64)) > MaxAllegato+3 {
		return nil, fmt.Errorf("attachment: oltre %d MiB", MaxAllegato>>20)
	}
	corpo, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("attachment: base64 non valido")
	}
	if len(corpo) == 0 || len(corpo) > MaxAllegato {
		return nil, fmt.Errorf("attachment: dimensione %d byte fuori scala (1-%d)", len(corpo), MaxAllegato)
	}
	// Un "PDF" che non comincia come un PDF è un'altra cosa con l'etichetta
	// sbagliata: meglio non spedirlo.
	if tipo == "application/pdf" && !bytes.HasPrefix(corpo, []byte("%PDF-")) {
		return nil, fmt.Errorf("attachment: il contenuto non è un PDF")
	}
	if tipo == "application/json" && !json.Valid(corpo) {
		return nil, fmt.Errorf("attachment: il contenuto non è un JSON valido")
	}
	// Lo stesso per uno ZIP: deve cominciare con l'intestazione locale.
	if tipo == "application/zip" && !bytes.HasPrefix(corpo, []byte("PK\x03\x04")) {
		return nil, fmt.Errorf("attachment: il contenuto non è uno ZIP")
	}
	return &allegato{Nome: nomeAllegato(xform.ToString(m["filename"]), est), Tipo: tipo, Corpo: corpo}, nil
}

// nomeAllegato riduce il nome a lettere e cifre ASCII, punto, trattino e
// trattino basso, senza percorso né punti iniziali, con l'estensione del
// tipo. Il nome finisce in un header MIME: niente virgolette, a capo o
// caratteri non ASCII da codificare.
func nomeAllegato(nome, est string) string {
	nome = path.Base(strings.ReplaceAll(strings.TrimSpace(nome), "\\", "/"))
	var b strings.Builder
	for _, r := range nome {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	s := b.String()
	if strings.HasSuffix(strings.ToLower(s), est) {
		s = s[:len(s)-len(est)]
	}
	s = strings.TrimLeft(s, "._")
	if len(s) > maxNomeAllegato-len(est) {
		s = s[:maxNomeAllegato-len(est)]
	}
	if s = strings.TrimRight(s, "._"); s == "" {
		s = "allegato"
	}
	return s + est
}

func troncaTesto(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// scriviBase64 scrive b in base64 a righe di 76 caratteri, come vuole MIME.
func scriviBase64(m *bytes.Buffer, b []byte) {
	enc := base64.StdEncoding.EncodeToString(b)
	for len(enc) > 76 {
		m.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	if enc != "" {
		m.WriteString(enc + "\r\n")
	}
}
