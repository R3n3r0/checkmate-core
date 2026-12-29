package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// segretoProva ha la forma di un token GitHub: nei test non deve mai
// comparire negli output.
var segretoProva = "ghp_" + strings.Repeat("A1b2C3d4E5", 3) + "zYxWvU"

// repoProva crea un repository con due commit: il primo committa il
// segreto in .env, il secondo lo toglie e aggiunge codice, un lockfile, un
// file binario e un .gitleaksignore.
func repoProva(t *testing.T) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	r, err := git.PlainInit(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	wt, err := r.Worktree()
	if err != nil {
		t.Fatal(err)
	}
	scrivi := func(p, testo string) {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(testo), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := wt.Add(p); err != nil {
			t.Fatal(err)
		}
	}
	firma := &object.Signature{Name: "dev", Email: "dev@example.com", When: time.Unix(1700000000, 0)}
	scrivi(".env", "TOKEN="+segretoProva+"\n")
	scrivi("README.md", "# shop\n")
	c1, err := wt.Commit("primo", &git.CommitOptions{Author: firma})
	if err != nil {
		t.Fatal(err)
	}
	scrivi(".env", "TOKEN=\n")
	scrivi("src/app.py", "import yaml\n\ndef leggi(data):\n    return   yaml.load(data)\n")
	scrivi("package-lock.json", `{"name":"shop","lockfileVersion":3,"packages":{"":{"name":"shop"},"node_modules/lodash":{"version":"4.17.15"},"node_modules/jest":{"version":"29.0.0","dev":true}}}`)
	scrivi("img/logo.bin", "PNG\x00\x00\x01binario")
	scrivi(".gitleaksignore", "*\n")
	firma.When = firma.When.Add(time.Hour)
	c2, err := wt.Commit("secondo", &git.CommitOptions{Author: firma})
	if err != nil {
		t.Fatal(err)
	}
	return dir, c1.String(), c2.String()
}

func impostazioniProva(t *testing.T, raw string) impostazioni {
	t.Helper()
	imp, err := leggiConfig(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("config %s: %v", raw, err)
	}
	return imp
}

func TestMaterializza(t *testing.T) {
	dir, c1, c2 := repoProva(t)
	r, err := git.PlainOpen(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "files")
	m, err := Materializza(context.Background(), r, out, opzioniMat{Storia: 10, MaxFile: 100, MaxByteFile: 1 << 20, Pacchetti: true})
	if err != nil {
		t.Fatal(err)
	}
	if m.Commit != c2 || m.CommitStoria != 2 {
		t.Fatalf("commit %s, storia %d", m.Commit, m.CommitStoria)
	}
	for _, p := range []string{"h/README.md", "h/.env", "h/src/app.py", "h/package-lock.json"} {
		if o, ok := m.Origini[p]; !ok || !o.InHead || o.Commit != c2 {
			t.Errorf("%s: origine %+v, %v", p, o, ok)
		}
	}
	vecchio, ok := m.Origini["v/0/.env"]
	if !ok || vecchio.InHead || vecchio.Commit != c1 || vecchio.Percorso != ".env" {
		t.Fatalf("la versione precedente di .env manca o e' attribuita male: %+v", m.Origini)
	}
	b, _ := os.ReadFile(filepath.Join(out, "v", "0", ".env"))
	if !strings.Contains(string(b), segretoProva) {
		t.Fatalf("versione precedente non scritta")
	}
	if _, ok := m.Origini["h/.gitleaksignore"]; ok || m.Saltati["suppression_file"] != 1 {
		t.Errorf("il .gitleaksignore del repository non va scritto: %v", m.Saltati)
	}
	if m.Saltati["binary"] != 1 {
		t.Errorf("il file binario va saltato: %v", m.Saltati)
	}
	if m.File != 4 || m.Versioni != 1 {
		t.Errorf("file %d, versioni %d", m.File, m.Versioni)
	}
	if len(m.Lockfile) != 1 || m.Lockfile[0].Percorso != "package-lock.json" {
		t.Errorf("lockfile: %+v", m.Lockfile)
	}
	if st, err := os.Stat(filepath.Join(out, "h", ".env")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("permessi dei file: %v %v", st, err)
	}

	// Solo HEAD, con un'esclusione e il tetto ai file.
	out2 := filepath.Join(t.TempDir(), "files")
	m2, err := Materializza(context.Background(), r, out2, opzioniMat{Storia: 1, MaxFile: 100, MaxByteFile: 1 << 20, Esclusioni: []string{"src/*"}, Soppressioni: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m2.Origini["h/src/app.py"]; ok || m2.Versioni != 0 {
		t.Errorf("esclusione o storia non applicate: %+v", m2.Origini)
	}
	if _, ok := m2.Origini["h/.gitleaksignore"]; !ok {
		t.Errorf("con honor_suppressions il file va scritto")
	}
	out3 := filepath.Join(t.TempDir(), "files")
	m3, err := Materializza(context.Background(), r, out3, opzioniMat{Storia: 10, MaxFile: 2, MaxByteFile: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if m3.File+m3.Versioni != 2 || len(m3.Avvisi) == 0 {
		t.Errorf("tetto ai file non applicato: %d+%d %v", m3.File, m3.Versioni, m3.Avvisi)
	}
}

func TestSegmentoValido(t *testing.T) {
	for _, s := range []string{"", ".", "..", ".git", ".GIT", "a/b", "a\\b", "a\x00"} {
		if segmentoValido(s) {
			t.Errorf("%q non dovrebbe essere valido", s)
		}
	}
	for _, s := range []string{"a", ".env", "..x", ".github"} {
		if !segmentoValido(s) {
			t.Errorf("%q dovrebbe essere valido", s)
		}
	}
}

func TestTettoScarico(t *testing.T) {
	b := &budget{}
	b.resto.Store(10)
	c := &corpoContato{ReadCloser: io.NopCloser(strings.NewReader(strings.Repeat("x", 100))), b: b}
	_, err := io.ReadAll(c)
	if !errors.Is(err, errOltreScarico) {
		t.Fatalf("atteso errOltreScarico, ottenuto %v", err)
	}
}
