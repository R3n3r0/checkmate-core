package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateName(t *testing.T) {
	validi := []string{"my-check", "tls", "http-header-2", "a1"}
	nonValidi := []string{"", "My-Check", "my_check", "-check", "check-", "my--check", "1check", "my check", "../x", strings.Repeat("a", maxNameLen+1)}
	for _, n := range validi {
		o := options{Name: n, Category: "scan", Module: "m"}
		if err := o.validate(); err != nil {
			t.Errorf("%q rifiutato: %v", n, err)
		}
	}
	for _, n := range nonValidi {
		o := options{Name: n, Category: "scan", Module: "m"}
		if err := o.validate(); err == nil {
			t.Errorf("%q accettato", n)
		}
	}
	o := options{Name: "x", Category: "scanner", Module: "m"}
	if err := o.validate(); err == nil {
		t.Error("categoria sconosciuta accettata")
	}
	o = options{Name: "my-check", Category: "scan", Module: "m"}
	if err := o.validate(); err != nil || o.Dir != filepath.Join("plugins", "my_check") {
		t.Errorf("directory di default %q (err %v)", o.Dir, err)
	}
}

// TestNonSovrascrive verifica che un file già presente non venga toccato e
// che la generazione si fermi prima di scrivere gli altri.
func TestNonSovrascrive(t *testing.T) {
	dir := t.TempDir()
	readme := filepath.Join(dir, "README.md")
	if err := os.WriteFile(readme, []byte("mio"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := generate(options{Name: "my-check", Category: "scan", Dir: dir, Module: "m"})
	if err == nil {
		t.Fatal("generazione su un file esistente riuscita")
	}
	if b, _ := os.ReadFile(readme); string(b) != "mio" {
		t.Fatal("README.md esistente sovrascritto")
	}
	if _, err := os.Stat(filepath.Join(dir, "main.go")); !os.IsNotExist(err) {
		t.Fatal("main.go creato nonostante il conflitto")
	}
}

// TestScheletroCompilaEPassaITest genera il plugin dentro il modulo, con e
// senza findings, e verifica con go vet e go test che compili e che i suoi
// test passino.
func TestScheletroCompilaEPassaITest(t *testing.T) {
	if testing.Short() {
		t.Skip("compila il plugin generato")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("toolchain go non disponibile")
	}
	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(moduleRoot, "go.mod")); err != nil {
		t.Skipf("go.mod non trovato in %s", moduleRoot)
	}
	// Il prefisso "_" tiene la directory fuori da ./... se il test venisse
	// interrotto prima della pulizia.
	base, err := os.MkdirTemp(filepath.Join(moduleRoot, "cmd", "plugin-new"), "_gen")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })

	for _, findings := range []bool{false, true} {
		name := "my-check"
		if findings {
			name = "my-check-findings"
		}
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(base, strings.ReplaceAll(name, "-", "_"))
			files, err := generate(options{Name: name, Category: "scan", Dir: dir, Findings: findings, Module: "go-va-continous-scanner"})
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			if len(files) != 3 {
				t.Fatalf("file generati: %v", files)
			}
			src, _ := os.ReadFile(filepath.Join(dir, "main.go"))
			if strings.Contains(string(src), "FindingsPort") != findings {
				t.Fatalf("uscita findings presente=%v, attesa %v", !findings, findings)
			}

			rel, err := filepath.Rel(moduleRoot, dir)
			if err != nil {
				t.Fatal(err)
			}
			pkg := "./" + filepath.ToSlash(rel)
			for _, args := range [][]string{{"vet", pkg}, {"test", "-count=1", pkg}} {
				cmd := exec.Command(goBin, args...)
				cmd.Dir = moduleRoot
				cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
				}
			}
		})
	}
}
