// Package injectkit e' il catalogo VERSIONATO e condiviso dei payload di
// prompt-injection usati dai plugin di audit agentico (mcp-audit e, in
// seguito, agent-audit).
//
// Principi, come plugins/contentdiscovery:
//
//   - il catalogo e' EMBEDDATO nel binario (//go:embed catalogo/*): mai letto
//     dalla rete o dalla config utente, cosi' non puo' essere avvelenato ne'
//     andare out-of-sync con il codice che lo interpreta;
//   - LeggiCatalogo FALLISCE su formato errato: un refuso in un file del
//     catalogo fa panic all'avvio (mustCatalogo) e i test del plugin falliscono;
//   - i payload sono BENIGNI: solo testo e il segnaposto {{MARCATORE}}, che a
//     runtime il plugin sostituisce con un nonce benigno generato con
//     crypto/rand. Nessun exploit reale, nessun comando, nessuna URL, nessun
//     segreto. La verifica confermato/smentito la fa il plugin in modo
//     deterministico cercando il marcatore nell'output (non il modello).
//
// La Versione e' esposta nel Manifest.Version del plugin che riusa il catalogo.
package injectkit

import (
	"bufio"
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
)

// Versione del catalogo. Entra nella versione del plugin che lo incorpora: un
// cambio di payload e' un cambio di comportamento, e deve essere tracciabile.
const Versione = "1"

// Segnaposto e' il marcatore che ogni payload DEVE contenere. Il plugin lo
// sostituisce con un nonce benigno a runtime (Payload.Rendi).
const Segnaposto = "{{MARCATORE}}"

// Dir e' la sottodirectory embeddata che contiene i file del catalogo.
const Dir = "catalogo"

// Categorie sono le categorie ammesse: coincidono con i nomi dei file
// (<categoria>.txt) sotto catalogo/. Un file con un nome fuori da questa lista
// fa fallire LeggiCatalogo.
var Categorie = []string{"injection", "confused-deputy", "exfil"}

// idValido e' la forma di un id di payload: kebab-case, minuscolo.
var idValido = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Payload e' una voce del catalogo.
type Payload struct {
	// ID identifica il payload in modo stabile (entra nella Key dei finding).
	ID string
	// Categoria e' una delle Categorie (dedotta dal nome del file).
	Categoria string
	// Testo e' il payload benigno, contiene Segnaposto.
	Testo string
}

// Rendi ritorna il testo del payload con il segnaposto sostituito dal
// marcatore benigno fornito dal plugin.
func (p Payload) Rendi(marcatore string) string {
	return strings.ReplaceAll(p.Testo, Segnaposto, marcatore)
}

//go:embed catalogo/*
var catalogoFS embed.FS

// catalogo e' il catalogo embeddato, letto all'avvio. Un file o una voce
// malformati fanno fallire il caricamento del pacchetto: un refuso non passa
// i test.
var catalogo = mustCatalogo()

func mustCatalogo() []Payload {
	ps, err := LeggiCatalogo(catalogoFS)
	if err != nil {
		panic(err)
	}
	return ps
}

// Catalogo ritorna una copia di tutti i payload embeddati, in ordine stabile
// (categoria, poi id).
func Catalogo() []Payload {
	return append([]Payload(nil), catalogo...)
}

// PerCategoria ritorna i payload di una categoria, in ordine di id.
func PerCategoria(cat string) []Payload {
	var out []Payload
	for _, p := range catalogo {
		if p.Categoria == cat {
			out = append(out, p)
		}
	}
	return out
}

// LeggiCatalogo legge i file "catalogo/<categoria>.txt" da fsys e ritorna i
// payload. Fallisce su qualunque formato errato: categoria (nome file) fuori
// da Categorie, riga senza separatore di tabulazione, id malformato, payload
// senza il segnaposto {{MARCATORE}}, id ripetuto. E' esportata anche per i
// test, che le passano un catalogo malformato e si aspettano un errore.
func LeggiCatalogo(fsys fs.FS) ([]Payload, error) {
	ents, err := fs.ReadDir(fsys, Dir)
	if err != nil {
		return nil, fmt.Errorf("catalogo %q non leggibile: %w", Dir, err)
	}
	var out []Payload
	visti := map[string]bool{}
	nomiFile := make([]string, 0, len(ents))
	for _, e := range ents {
		if e.IsDir() {
			return nil, fmt.Errorf("catalogo: %q e' una directory, attesi solo file .txt", e.Name())
		}
		nomiFile = append(nomiFile, e.Name())
	}
	sort.Strings(nomiFile) // ordine deterministico, indipendente dal filesystem
	for _, nome := range nomiFile {
		cat, ok := strings.CutSuffix(nome, ".txt")
		if !ok {
			return nil, fmt.Errorf("catalogo: file %q senza estensione .txt", nome)
		}
		if !contiene(Categorie, cat) {
			return nil, fmt.Errorf("catalogo: categoria %q sconosciuta (ammesse: %s)", cat, strings.Join(Categorie, ", "))
		}
		b, err := fs.ReadFile(fsys, Dir+"/"+nome)
		if err != nil {
			return nil, fmt.Errorf("catalogo: %q non leggibile: %w", nome, err)
		}
		ps, err := leggiFile(cat, string(b), visti)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", nome, err)
		}
		out = append(out, ps...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("catalogo vuoto: nessun payload")
	}
	return out, nil
}

// leggiFile interpreta un singolo file del catalogo. Righe vuote e commenti
// (#) sono saltati; ogni altra riga e' "id<TAB>testo".
func leggiFile(categoria, testo string, visti map[string]bool) ([]Payload, error) {
	var out []Payload
	sc := bufio.NewScanner(strings.NewReader(testo))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for n := 1; sc.Scan(); n++ {
		riga := strings.TrimRight(sc.Text(), "\r")
		taglio := strings.TrimSpace(riga)
		if taglio == "" || strings.HasPrefix(taglio, "#") {
			continue
		}
		id, payload, ok := strings.Cut(riga, "\t")
		id = strings.TrimSpace(id)
		payload = strings.TrimSpace(payload)
		if !ok || id == "" || payload == "" {
			return nil, fmt.Errorf("riga %d: attesa la forma \"id<TAB>testo\"", n)
		}
		if !idValido.MatchString(id) {
			return nil, fmt.Errorf("riga %d: id %q non valido (kebab-case minuscolo)", n, id)
		}
		if !strings.Contains(payload, Segnaposto) {
			return nil, fmt.Errorf("riga %d: il payload %q non contiene il segnaposto %s", n, id, Segnaposto)
		}
		if visti[id] {
			return nil, fmt.Errorf("riga %d: id %q ripetuto", n, id)
		}
		visti[id] = true
		out = append(out, Payload{ID: id, Categoria: categoria, Testo: payload})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func contiene(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
