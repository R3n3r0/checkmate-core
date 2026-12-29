package plugins

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/mod/modfile"

	"go-va-continous-scanner/logger"
)

// buildTimeout limita la compilazione di un plugin da sorgente: senza un tetto,
// un repository ostile potrebbe tenere occupata la build indefinitamente.
const buildTimeout = 5 * time.Minute

// rejectSymlinks rifiuta un clone che contiene link simbolici. Un link nel
// sorgente fa leggere a go build file dell'host (go.mod -> /etc/passwd, un
// .go che punta a un segreto), e il compilatore ne riporta il contenuto negli
// errori. Un plugin Go non ha motivo di averne.
func rejectSymlinks(root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// WalkDir usa Lstat: un link a directory non viene attraversato e
		// risulta qui come ModeSymlink.
		if d.Type()&fs.ModeSymlink != 0 {
			rel, _ := filepath.Rel(root, path)
			return fmt.Errorf("il repository contiene un link simbolico (%s): non ammesso", filepath.ToSlash(rel))
		}
		return nil
	})
}

// checkLocalReplaces rifiuta un go.mod con replace verso directory fuori dal
// clone. "replace x => ../../../home/scanner/.ssh" non è codice che il
// repository porta con sé: farebbe compilare sorgenti dell'host, e attraverso
// //go:embed finire nel binario restituito i file che ci sono accanto. Solo il
// go.mod del modulo principale conta: go ignora i replace delle dipendenze.
func checkLocalReplaces(repoPath, modDir string) error {
	gomod := filepath.Join(modDir, "go.mod")
	data, err := os.ReadFile(gomod)
	if os.IsNotExist(err) {
		return nil // senza go.mod la build fallisce da sé
	}
	if err != nil {
		return err
	}
	f, err := modfile.Parse(gomod, data, nil)
	if err != nil {
		return fmt.Errorf("go.mod del repository non valido")
	}
	for _, r := range f.Replace {
		target := r.New.Path
		if !modfile.IsDirectoryPath(target) {
			continue // replace verso un altro modulo: scaricato e verificato come gli altri
		}
		if filepath.IsAbs(target) {
			return fmt.Errorf("go.mod: replace %s => %s punta fuori dal repository", r.Old.Path, target)
		}
		rel, err := filepath.Rel(repoPath, filepath.Join(modDir, filepath.FromSlash(target)))
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("go.mod: replace %s => %s punta fuori dal repository", r.Old.Path, target)
		}
	}
	return nil
}

// buildPlugin compila il package indicato dentro il clone.
//
// La compilazione avviene con CGO disabilitato: riduce la superficie del
// toolchain invocato su codice non fidato ed evita che il binario dipenda dalle
// librerie di sistema dell'host su cui poi girerà sandboxato. -buildvcs=false
// evita di eseguire git sul clone, -trimpath di incidere nel binario i
// percorsi del server.
//
// L'output del compilatore va solo nei log: può contenere percorsi del server
// e, se qualcosa sfuggisse ai controlli, frammenti di file dell'host.
func buildPlugin(ctx context.Context, repoPath, subPath, outPath, cacheDir string) error {
	goBin, err := exec.LookPath("go")
	if err != nil {
		logger.LogErrorWithLine(err, "toolchain go non trovata")
		return fmt.Errorf("toolchain go non disponibile sul server")
	}

	// Un repository può avere due forme: il modulo alla radice con il plugin in
	// un sottodirectory (monorepo), oppure il modulo dentro il sottodirectory
	// stesso. Nel primo caso si compila dalla radice indicando il package, nel
	// secondo ci si sposta nel modulo: altrimenti go non troverebbe go.mod.
	pkgDir, pkg := repoPath, "."
	if subPath != "" {
		clean := filepath.Clean(subPath)
		full := filepath.Join(repoPath, clean)

		// Difesa in profondità: il percorso risolto deve restare nel clone.
		rel, err := filepath.Rel(repoPath, full)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("sub_path esce dal repository")
		}
		if _, err := os.Stat(full); err != nil {
			return fmt.Errorf("sub_path %q non esiste nel repository", subPath)
		}

		if _, err := os.Stat(filepath.Join(full, "go.mod")); err == nil {
			pkgDir = full
		} else {
			pkg = "./" + filepath.ToSlash(clean)
		}
	}

	modDir := pkgDir
	if pkg != "." {
		modDir = repoPath
	}
	if err := checkLocalReplaces(repoPath, modDir); err != nil {
		return err
	}

	buildCtx, cancel := context.WithTimeout(ctx, buildTimeout)
	defer cancel()

	cmd := exec.CommandContext(buildCtx, goBin, "build",
		"-trimpath", "-buildvcs=false", "-modcacherw", "-o", outPath, pkg)
	cmd.Dir = pkgDir
	cmd.Env = buildEnv(cacheDir)

	out, err := cmd.CombinedOutput()
	if err != nil {
		if buildCtx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("compilazione interrotta dopo %s", buildTimeout)
		}
		logger.LogErrorWithLine(err, fmt.Sprintf("compilazione del plugin fallita:\n%s", strings.TrimSpace(string(out))))
		return fmt.Errorf("compilazione del plugin fallita: i dettagli sono nei log del server")
	}
	if _, err := os.Stat(outPath); err != nil {
		return fmt.Errorf("la compilazione non ha prodotto un binario")
	}
	return nil
}
