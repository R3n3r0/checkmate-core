package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// elencoFlessibile legge un campo che nuclei scrive a volte come lista e a
// volte come stringa (separata da virgole): reference, tags, cve-id, cwe-id
// cambiano forma fra versioni e fra template.
type elencoFlessibile []string

func (e *elencoFlessibile) UnmarshalJSON(b []byte) error {
	var lista []string
	if err := json.Unmarshal(b, &lista); err == nil {
		*e = lista
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		// null, numeri, oggetti: il campo non c'e'.
		*e = nil
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	*e = out
	return nil
}

// numeroFlessibile legge un numero scritto come numero o come stringa.
type numeroFlessibile float64

func (n *numeroFlessibile) UnmarshalJSON(b []byte) error {
	var f float64
	if err := json.Unmarshal(b, &f); err == nil {
		*n = numeroFlessibile(f)
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		if f, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
			*n = numeroFlessibile(f)
		}
	}
	return nil
}

// Risultato e' una riga dell'output -jsonl di nuclei, ridotta ai campi che
// servono. Con -omit-raw richiesta e risposta non ci sono.
type Risultato struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name           string           `json:"name"`
		Severity       string           `json:"severity"`
		Description    string           `json:"description"`
		Remediation    string           `json:"remediation"`
		Reference      elencoFlessibile `json:"reference"`
		Tags           elencoFlessibile `json:"tags"`
		Classification *struct {
			CVEID       elencoFlessibile `json:"cve-id"`
			CWEID       elencoFlessibile `json:"cwe-id"`
			CVSSMetrics string           `json:"cvss-metrics"`
			CVSSScore   numeroFlessibile `json:"cvss-score"`
		} `json:"classification"`
	} `json:"info"`
	MatcherName      string           `json:"matcher-name"`
	ExtractorName    string           `json:"extractor-name"`
	Type             string           `json:"type"`
	Host             string           `json:"host"`
	Port             string           `json:"port"`
	MatchedAt        string           `json:"matched-at"`
	ExtractedResults elencoFlessibile `json:"extracted-results"`
	IP               string           `json:"ip"`
	Timestamp        string           `json:"timestamp"`
}

// Interpretazione e' l'esito della lettura dell'output.
type Interpretazione struct {
	Risultati []Risultato
	// Scartate sono le righe che non sono un risultato (testo, JSON senza
	// template-id).
	Scartate int
	// Troncato dice che le righe erano piu' di maxRisultati.
	Troncato bool
}

// Interpreta legge l'output -jsonl: una riga JSON per riscontro. Le righe che
// non sono JSON (un avviso finito su stdout) si contano e si scartano; una
// riga oltre maxRiga e' un errore, perche' con -omit-raw non dovrebbe esistere.
func Interpreta(out []byte) (Interpretazione, error) {
	var r Interpretazione
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), maxRiga)
	for sc.Scan() {
		riga := bytes.TrimSpace(sc.Bytes())
		if len(riga) == 0 {
			continue
		}
		if riga[0] != '{' {
			r.Scartate++
			continue
		}
		var ris Risultato
		if err := json.Unmarshal(riga, &ris); err != nil || strings.TrimSpace(ris.TemplateID) == "" {
			r.Scartate++
			continue
		}
		if len(r.Risultati) >= maxRisultati {
			r.Troncato = true
			break
		}
		r.Risultati = append(r.Risultati, ris)
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return r, fmt.Errorf("output di nuclei non interpretabile: riga oltre %d KiB", maxRiga>>10)
		}
		return r, fmt.Errorf("output di nuclei non interpretabile: %w", err)
	}
	return r, nil
}
