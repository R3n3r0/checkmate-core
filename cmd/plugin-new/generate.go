package main

import (
	"bytes"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"strings"
	"text/template"
)

// generate crea la directory e i tre file. Ritorna i percorsi creati. Se un
// file esiste già si ferma senza toccarlo; i file creati prima restano.
func generate(o options) ([]string, error) {
	if err := o.validate(); err != nil {
		return nil, err
	}
	d := tmplData{
		Name:          o.Name,
		Category:      o.Category,
		CategoryConst: categoryConst(o.Category),
		Findings:      o.Findings,
		Module:        o.Module,
		Dir:           filepath.ToSlash(o.Dir),
		BinName:       strings.ReplaceAll(o.Name, "-", "_"),
	}

	type file struct {
		name  string
		tmpl  *template.Template
		gofmt bool
	}
	plan := []file{
		{"main.go", mainTmpl, true},
		{"main_test.go", testTmpl, true},
		{"README.md", readmeTmpl, false},
	}

	// Si producono tutti i contenuti prima di scrivere: un errore di template
	// non deve lasciare una directory a metà.
	contents := make([][]byte, len(plan))
	for i, f := range plan {
		var buf bytes.Buffer
		if err := f.tmpl.Execute(&buf, d); err != nil {
			return nil, fmt.Errorf("generazione di %s: %w", f.name, err)
		}
		b := buf.Bytes()
		if f.gofmt {
			formatted, err := format.Source(b)
			if err != nil {
				return nil, fmt.Errorf("formattazione di %s: %w", f.name, err)
			}
			b = formatted
		}
		contents[i] = b
	}

	// Controllo preventivo, per non lasciare un plugin a metà quando la
	// directory contiene già uno dei file.
	for _, f := range plan {
		p := filepath.Join(o.Dir, f.name)
		if _, err := os.Lstat(p); err == nil {
			return nil, fmt.Errorf("%s esiste già: non lo sovrascrivo (scegli un'altra -dir o rimuovilo)", p)
		}
	}

	if err := os.MkdirAll(o.Dir, 0o755); err != nil {
		return nil, fmt.Errorf("creazione di %s: %w", o.Dir, err)
	}
	var created []string
	for i, f := range plan {
		p := filepath.Join(o.Dir, f.name)
		if err := writeNewFile(p, contents[i]); err != nil {
			return created, fmt.Errorf("scrittura di %s: %w", p, err)
		}
		created = append(created, p)
	}
	return created, nil
}

// writeNewFile crea path con O_EXCL: fallisce se esiste già, link simbolici
// compresi, invece di troncarlo.
func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}
