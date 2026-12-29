// Package metrics tiene le metriche di processo del server e le scrive nel
// formato testuale di Prometheus (exposition format 0.0.4).
//
// È scritto a mano invece di usare prometheus/client_golang: servono pochi
// contatori e istogrammi, e una dipendenza in più (con procfs e il resto)
// per scriverli non vale. Le metriche vivono in memoria e ripartono da zero a
// ogni avvio, come per Prometheus deve fare un contatore dopo un riavvio.
//
// Le label hanno solo valori da insiemi chiusi o piccoli (stato di un run,
// ID di un plugin installato, template della route): mai percorsi grezzi,
// indirizzi o testi liberi, che farebbero esplodere il numero di serie.
package metrics

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// maxSerie è il tetto di serie per metrica: una label che cresce senza
// controllo (un bug, un plugin che cambia nome a ogni avvio) non deve
// riempire la memoria. Oltre il tetto le osservazioni nuove finiscono nella
// serie con tutte le label a "other".
const maxSerie = 2000

// altro è il valore delle label delle osservazioni oltre maxSerie.
const altro = "other"

// Metrica è una famiglia di serie che sa scriversi.
type Metrica interface {
	scrivi(w io.Writer) error
}

// Registro è un elenco ordinato di metriche.
type Registro struct {
	mu      sync.Mutex
	metrics []Metrica
}

// NuovoRegistro crea un registro vuoto.
func NuovoRegistro() *Registro { return &Registro{} }

// Registra aggiunge m al registro e la ritorna.
func (r *Registro) registra(m Metrica) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.metrics = append(r.metrics, m)
}

// Scrivi scrive tutte le metriche del registro, nell'ordine di registrazione.
func (r *Registro) Scrivi(w io.Writer) error {
	r.mu.Lock()
	ms := append([]Metrica(nil), r.metrics...)
	r.mu.Unlock()
	for _, m := range ms {
		if err := m.scrivi(w); err != nil {
			return err
		}
	}
	return nil
}

// famiglia raccoglie ciò che contatori e istogrammi hanno in comune.
type famiglia struct {
	nome      string
	help      string
	etichette []string
}

// chiave unisce i valori delle label in una chiave di mappa.
func chiave(valori []string) string { return strings.Join(valori, "\xff") }

// controlla verifica che i valori siano tanti quante le label: un errore di
// programmazione, non di dati, per questo panic.
func (f famiglia) controlla(valori []string) {
	if len(valori) != len(f.etichette) {
		panic(fmt.Sprintf("metrica %s: %d valori per %d label", f.nome, len(valori), len(f.etichette)))
	}
}

// intestazione scrive le righe HELP e TYPE.
func (f famiglia) intestazione(w io.Writer, tipo string) error {
	_, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", f.nome, escapeHelp(f.help), f.nome, tipo)
	return err
}

// etichetteTesto scrive {a="x",b="y"} con le label della famiglia ed extra in
// coda (le usa l'istogramma per "le"). Vuoto se non ci sono label.
func (f famiglia) etichetteTesto(valori []string, extra ...string) string {
	if len(valori) == 0 && len(extra) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, n := range f.etichette {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `%s="%s"`, n, EscapeLabel(valori[i]))
	}
	for i := 0; i+1 < len(extra); i += 2 {
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `%s="%s"`, extra[i], EscapeLabel(extra[i+1]))
	}
	b.WriteByte('}')
	return b.String()
}

// EscapeLabel applica l'escape dei valori delle label: backslash, virgolette e
// a capo.
func EscapeLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// escapeHelp applica l'escape del testo di HELP: backslash e a capo.
func escapeHelp(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(s)
}

// numero formatta un valore come lo vuole Prometheus.
func numero(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func tuttiAltro(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = altro
	}
	return out
}

func chiaviOrdinate[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
