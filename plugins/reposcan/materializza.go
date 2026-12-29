package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// --- materializzazione ---

// Cartelle dentro files/: l'albero di HEAD e le versioni dei commit
// precedenti, ognuna nella sua sottocartella.
const (
	dirHead   = "h"
	dirStoria = "v"
)

// Massimi dei lockfile letti in memoria per l'inventario.
const (
	maxByteLockfile   = 32 << 20
	maxByteLockTotali = 128 << 20
)

// file di soppressione che il repository potrebbe usare per spegnere i
// controlli: non si scrivono, salvo honor_suppressions.
var fileSoppressione = map[string]bool{".gitleaksignore": true, ".betterleaksignore": true, ".semgrepignore": true}

type opzioniMat struct {
	Storia       int
	MaxFile      int
	MaxByteFile  int64
	Esclusioni   []string
	Soppressioni bool
	Pacchetti    bool
}

// Origine dice da dove viene un file materializzato.
type Origine struct {
	// Percorso nel repository.
	Percorso string
	// Commit e' lo SHA del commit: HEAD per i file di HEAD, per una versione
	// precedente il commit piu' vecchio, entro history_depth, che la
	// contiene.
	Commit string
	InHead bool
}

// Lockfile e' un lockfile di HEAD letto per l'inventario.
type Lockfile struct {
	Percorso string
	Formato  string
	Dati     []byte
}

// Materializzato e' cio' che Materializza scrive e ricorda.
type Materializzato struct {
	// Dir e' la cartella files/: dentro, h/ (HEAD) e v/<n>/ (le versioni).
	Dir          string
	Commit       string
	CommitStoria int
	File         int
	Versioni     int
	Saltati      map[string]int
	Avvisi       []string
	// Origini, per percorso relativo a Dir con le barre "/".
	Origini  map[string]Origine
	Lockfile []Lockfile
}

// Materializza scrive in dir i file regolari dell'albero di HEAD e le
// versioni diverse degli stessi file nei commit precedenti, entro
// o.Storia commit. Niente checkout: si leggono gli oggetti, e solo file
// regolari ed eseguibili, testuali, entro i tetti e fuori dalle esclusioni.
// Link simbolici e submodule non diventano mai file.
func Materializza(ctx context.Context, r *git.Repository, dir string, o opzioniMat) (*Materializzato, error) {
	ref, err := r.Head()
	if err != nil {
		return nil, fmt.Errorf("HEAD del repository non leggibile: %v", err)
	}
	head, err := r.CommitObject(ref.Hash())
	if err != nil {
		// Un tag annotato: HEAD punta all'oggetto tag, non al commit.
		tag, terr := r.TagObject(ref.Hash())
		if terr != nil {
			return nil, fmt.Errorf("commit di HEAD non leggibile: %v", err)
		}
		if head, err = tag.Commit(); err != nil {
			return nil, fmt.Errorf("commit del tag non leggibile: %v", err)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	m := &Materializzato{Dir: dir, Commit: head.Hash.String(), Saltati: map[string]int{}, Origini: map[string]Origine{}}
	commits := storia(r, head, o.Storia)
	m.CommitStoria = len(commits)

	w := &scrittore{r: r, m: m, o: o, viste: map[string]bool{}, alberi: map[string]bool{}}
	// Prima HEAD, intero: e' l'albero che SAST e lockfile analizzano.
	if err := w.albero(ctx, head, true); err != nil {
		return nil, err
	}
	// Poi i commit precedenti, dal piu' vecchio: una versione di un file
	// prende il commit piu' vecchio che la contiene.
	for i := len(commits) - 1; i >= 1; i-- {
		if w.pieno {
			break
		}
		if err := w.albero(ctx, commits[i], false); err != nil {
			return nil, err
		}
	}
	if w.pieno {
		m.Avvisi = append(m.Avvisi, fmt.Sprintf("raggiunto il tetto di %d file o di %d MiB scritti: il resto del repository non e' analizzato", o.MaxFile, maxScritti>>20))
	}
	if m.Saltati["too_large"] > 0 {
		m.Avvisi = append(m.Avvisi, fmt.Sprintf("%d file oltre max_file_kb non analizzati", m.Saltati["too_large"]))
	}
	return m, nil
}

// storia ritorna HEAD e i commit precedenti, in ampiezza, fino a n. Con un
// clone shallow i genitori oltre il limite non ci sono: si salta.
func storia(r *git.Repository, head *object.Commit, n int) []*object.Commit {
	out := []*object.Commit{head}
	visti := map[plumbing.Hash]bool{head.Hash: true}
	for i := 0; i < len(out) && len(out) < n; i++ {
		for _, ph := range out[i].ParentHashes {
			if len(out) >= n {
				break
			}
			if visti[ph] {
				continue
			}
			visti[ph] = true
			c, err := r.CommitObject(ph)
			if err != nil {
				continue
			}
			out = append(out, c)
		}
	}
	return out
}

func leggiBlob(b *object.Blob, max int64) ([]byte, error) {
	rd, err := b.Reader()
	if err != nil {
		return nil, err
	}
	defer rd.Close()
	out, err := io.ReadAll(io.LimitReader(rd, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > max {
		return nil, fmt.Errorf("oltre %d byte", max)
	}
	return out, nil
}

// binario dice se il contenuto ha un byte nullo nei primi 8000 byte, come
// fa git.
func binario(b []byte) bool {
	if len(b) > 8000 {
		b = b[:8000]
	}
	return bytes.IndexByte(b, 0) >= 0
}
