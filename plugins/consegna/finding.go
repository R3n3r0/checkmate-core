// Package consegna e' la libreria comune dei plugin di integrazione
// (jira-ticket, github-issue, servicenow-ticket, siem-forward, defectdojo-push,
// markdown-report, sarif-export, notify): leggono una
// lista di finding da monte e la portano fuori dal sistema, in un ticket, in
// un SIEM o in un testo.
//
// Non e' un plugin. Raccoglie cio' che quei plugin devono fare tutti allo
// stesso modo, perche' e' proprio li' che si sbaglia: decodificare i finding
// in ingresso, leggere i segreti da variabili d'ambiente, validare le URL di
// base, parlare HTTP attraverso netguard con tetti e ritentativi, riportare
// gli errori senza segreti e fare l'escape dei campi non fidati.
//
// Nessuno di questi plugin emette un'uscita "findings": l'host attribuisce i
// finding al nodo che li emette, e un nodo di consegna che li ripetesse ne
// diventerebbe "proprietario" e potrebbe risolverli quando non li riceve.
package consegna

import (
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/plugincontract"
)

// MaxVoci e' il numero massimo di finding letti dall'ingresso: lo stesso
// tetto che l'host applica ai finding di un run.
const MaxVoci = 10000

// Voce e' un finding in ingresso, normalizzato, con la sua impronta.
type Voce struct {
	plugincontract.Finding
	// Impronta e' Finding.Fingerprint(), calcolata una volta.
	Impronta string `json:"fingerprint"`
	// FirstSeen e LastSeen arrivano solo se chi sta a monte li fornisce (per
	// esempio un export dell'API dei finding). Testo libero, gia' limitato.
	FirstSeen string `json:"first_seen,omitempty"`
	LastSeen  string `json:"last_seen,omitempty"`
	// Evento e' il passaggio nello storico (new, resolved, reopened,
	// changed) quando il finding arriva da finding-events@builtin; vuoto per
	// i finding di uno scanner. Un valore diverso da questi quattro si
	// ignora.
	Evento string `json:"event,omitempty"`
	// Owner, Tags e Criticality sono i metadati dell'host, quando chi sta a
	// monte li fornisce (finding-events, sla-breaches). Gia' limitati.
	Owner       string   `json:"owner,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Criticality string   `json:"criticality,omitempty"`
}

// Eventi dello storico che una Voce puo' portare.
const (
	EventoNuovo    = "new"
	EventoRisolto  = "resolved"
	EventoRiaperto = "reopened"
	EventoCambiato = "changed"
)

// Risolta dice se la voce e' un finding appena risolto: chi notifica lo
// annuncia come chiuso, non come un problema.
func (v Voce) Risolta() bool { return v.Evento == EventoRisolto }

// Ingresso e' il risultato di Decodifica.
type Ingresso struct {
	Voci []Voce
	// Scartati sono gli elementi non validi, Doppioni quelli con
	// un'impronta gia' vista, Oltre quelli oltre MaxVoci.
	Scartati, Doppioni, Oltre int
}

// Decodifica legge i finding da un valore arrivato su una porta d'ingresso.
// Accetta:
//
//   - una lista di finding (l'uscita findings di un plugin);
//   - una lista di liste (l'uscita di collect dopo un'iterazione);
//   - un finding singolo;
//   - un oggetto con un campo "findings" (l'esito intero di un nodo).
//
// Gli elementi che non superano Normalize vengono scartati e contati; a
// parita' di impronta resta quello piu' grave, come fa l'host. L'ordine e'
// per gravita' decrescente, poi per asset, kind e key: stabile da un run
// all'altro, cosi' i tetti tagliano sempre gli stessi.
func Decodifica(v any) (Ingresso, error) {
	var in Ingresso
	if v == nil {
		return in, fmt.Errorf("nessun finding in ingresso")
	}
	// Un giro per JSON tratta allo stesso modo le slice tipizzate del
	// runtime .so e le []any del subprocess.
	b, err := json.Marshal(v)
	if err != nil {
		return in, fmt.Errorf("finding in ingresso non serializzabili: %w", err)
	}
	var grezzo any
	if err := json.Unmarshal(b, &grezzo); err != nil {
		return in, fmt.Errorf("finding in ingresso non leggibili: %w", err)
	}
	var elementi []any
	if err := appiattisci(grezzo, 0, &elementi); err != nil {
		return in, err
	}

	indice := map[string]int{}
	for _, el := range elementi {
		m, ok := el.(map[string]any)
		if !ok {
			in.Scartati++
			continue
		}
		voce, ok := decodificaVoce(m)
		if !ok {
			in.Scartati++
			continue
		}
		if i, dup := indice[voce.Impronta]; dup {
			in.Doppioni++
			if voce.Severity.Rank() > in.Voci[i].Severity.Rank() {
				in.Voci[i] = voce
			}
			continue
		}
		if len(in.Voci) >= MaxVoci {
			in.Oltre++
			continue
		}
		indice[voce.Impronta] = len(in.Voci)
		in.Voci = append(in.Voci, voce)
	}
	Ordina(in.Voci)
	return in, nil
}

// appiattisci scende di al massimo due livelli di liste: oltre non c'e' un
// produttore legittimo, e una struttura annidata a piacere va rifiutata.
func appiattisci(v any, livello int, out *[]any) error {
	switch t := v.(type) {
	case []any:
		if livello >= 2 {
			return fmt.Errorf("finding in ingresso annidati troppo in profondita'")
		}
		for _, el := range t {
			if err := appiattisci(el, livello+1, out); err != nil {
				return err
			}
		}
	case map[string]any:
		if fs, ok := t[plugincontract.FindingsPort]; ok && livello == 0 {
			if _, eFinding := t["asset"]; !eFinding {
				return appiattisci(fs, 1, out)
			}
		}
		*out = append(*out, t)
	default:
		if livello == 0 {
			return fmt.Errorf("ingresso non valido: serve una lista di finding")
		}
		*out = append(*out, t)
	}
	return nil
}
