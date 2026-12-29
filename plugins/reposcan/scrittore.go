package main

import (
	"context"
	"fmt"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/lockfilekit"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
)

type scrittore struct {
	r      *git.Repository
	m      *Materializzato
	o      opzioniMat
	viste  map[string]bool // percorso + blob gia' scritti
	alberi map[string]bool // percorso + albero gia' visitati
	byte   int64
	lockB  int64
	pieno  bool
}

func (w *scrittore) albero(ctx context.Context, c *object.Commit, inHead bool) error {
	t, err := c.Tree()
	if err != nil {
		return fmt.Errorf("albero del commit %s non leggibile: %v", c.Hash.String()[:12], err)
	}
	return w.visita(ctx, t, "", c.Hash.String(), inHead)
}

// segmentoValido rifiuta i nomi che porterebbero fuori dalla cartella o in
// una .git: un packfile ostile puo' contenerne.
func segmentoValido(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.EqualFold(s, ".git") && !strings.ContainsAny(s, "/\\\x00")
}

func (w *scrittore) visita(ctx context.Context, t *object.Tree, prefisso, commit string, inHead bool) error {
	for _, e := range t.Entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if w.pieno {
			return nil
		}
		if !segmentoValido(e.Name) {
			w.m.Saltati["invalid_name"]++
			continue
		}
		p := e.Name
		if prefisso != "" {
			p = prefisso + "/" + e.Name
		}
		switch e.Mode {
		case filemode.Dir:
			k := p + "\x00" + e.Hash.String()
			if w.alberi[k] {
				continue
			}
			w.alberi[k] = true
			if escluso(w.o.Esclusioni, p+"/") {
				w.m.Saltati["excluded"]++
				continue
			}
			sub, err := w.r.TreeObject(e.Hash)
			if err != nil {
				w.m.Saltati["missing_object"]++
				continue
			}
			if err := w.visita(ctx, sub, p, commit, inHead); err != nil {
				return err
			}
		case filemode.Regular, filemode.Executable, filemode.Deprecated:
			if err := w.file(e, p, commit, inHead); err != nil {
				return err
			}
		case filemode.Symlink:
			w.m.Saltati["symlink"]++
		case filemode.Submodule:
			w.m.Saltati["submodule"]++
		default:
			w.m.Saltati["other"]++
		}
	}
	return nil
}

func escluso(glob []string, p string) bool {
	for _, g := range glob {
		if findingkit.Glob(g, p) || findingkit.Glob(g, strings.TrimSuffix(p, "/")) {
			return true
		}
	}
	return false
}

func (w *scrittore) file(e object.TreeEntry, p, commit string, inHead bool) error {
	k := p + "\x00" + e.Hash.String()
	if w.viste[k] {
		return nil
	}
	w.viste[k] = true
	if escluso(w.o.Esclusioni, p) {
		w.m.Saltati["excluded"]++
		return nil
	}
	if !w.o.Soppressioni && fileSoppressione[strings.ToLower(path.Base(p))] {
		w.m.Saltati["suppression_file"]++
		return nil
	}
	blob, err := w.r.BlobObject(e.Hash)
	if err != nil {
		w.m.Saltati["missing_object"]++
		return nil
	}
	// I lockfile di HEAD vanno all'inventario anche se oltre max_file_kb.
	if inHead && w.o.Pacchetti && len(w.m.Lockfile) < maxLockfile {
		if f := lockfilekit.FormatoDaNome(path.Base(p)); f != "" && blob.Size <= maxByteLockfile && w.lockB+blob.Size <= maxByteLockTotali {
			if b, err := leggiBlob(blob, maxByteLockfile); err == nil {
				w.lockB += int64(len(b))
				w.m.Lockfile = append(w.m.Lockfile, Lockfile{Percorso: p, Formato: f, Dati: b})
			}
		}
	}
	if blob.Size > w.o.MaxByteFile {
		w.m.Saltati["too_large"]++
		return nil
	}
	if w.m.File+w.m.Versioni >= w.o.MaxFile || w.byte+blob.Size > maxScritti {
		w.pieno = true
		return nil
	}
	b, err := leggiBlob(blob, w.o.MaxByteFile)
	if err != nil {
		w.m.Saltati["unreadable"]++
		return nil
	}
	if binario(b) {
		w.m.Saltati["binary"]++
		return nil
	}
	rel := dirHead + "/" + p
	if !inHead {
		rel = fmt.Sprintf("%s/%d/%s", dirStoria, w.m.Versioni, p)
	}
	dest := filepath.Join(w.m.Dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		// Un nome che collide (maiuscole su un filesystem che non le
		// distingue): resta il primo.
		w.m.Saltati["name_collision"]++
		return nil
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("scrittura di un file del repository: %w", err)
	}
	w.byte += int64(len(b))
	w.m.Origini[rel] = Origine{Percorso: p, Commit: commit, InHead: inHead}
	if inHead {
		w.m.File++
	} else {
		w.m.Versioni++
	}
	return nil
}
