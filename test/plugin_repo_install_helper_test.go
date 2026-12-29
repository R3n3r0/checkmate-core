package test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/file_manager"
	"go-va-continous-scanner/services/git_service"
	"go-va-continous-scanner/services/plugins"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/assert"
)

// Plugin d'esempio pubblicato in un repository di terze parti. Parla il
// protocollo stdio usando solo la standard library, senza importare il modulo
// dell'host: è esattamente la situazione di un plugin scritto da altri.
const repoPluginSource = `package main

import (
	"bufio"
	"encoding/json"
	"os"
)

type req struct {
	Method string ` + "`json:\"method\"`" + `
}

func main() {
	out := bufio.NewWriter(os.Stdout)
	emit := func(v any) {
		b, _ := json.Marshal(v)
		out.Write(b)
		out.WriteByte('\n')
		out.Flush()
	}

	emit(map[string]any{"magic": "go-va-plugin/v1", "api_version": 1})

	manifest := map[string]any{
		"name":        "repo-plugin",
		"version":     "1.0.0",
		"api_version": 1,
		"category":    "scan",
		"outputs":     []map[string]string{{"name": "esito", "type": "report"}},
		"ui":          map[string]string{"type": "text"},
	}

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		var r req
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			continue
		}
		switch r.Method {
		case "manifest":
			emit(map[string]any{"ok": true, "manifest": manifest})
		case "execute":
			emit(map[string]any{"ok": true, "output": map[string]any{
				"data": map[string]any{"esito": "compilato dal repository"},
			}})
		default:
			emit(map[string]any{"ok": false, "error": "metodo sconosciuto"})
		}
	}
}
`

const repoPluginGoMod = "module repo-plugin\n\ngo 1.22\n"

// publishPluginRepo crea un repository git contenente il sorgente del plugin,
// con un tag.
//
// subDir indica dove mettere il sorgente; moduleAtRoot sceglie la forma del
// repository: go.mod alla radice (monorepo) oppure dentro il sottodirectory.
func publishPluginRepo(t *testing.T, subDir string, moduleAtRoot bool) string {
	t.Helper()

	dir := t.TempDir()
	target := dir
	if subDir != "" {
		target = filepath.Join(dir, subDir)
		assert.NoError(t, os.MkdirAll(target, 0o755))
	}

	modDir := target
	if moduleAtRoot {
		modDir = dir
	}
	assert.NoError(t, os.WriteFile(filepath.Join(modDir, "go.mod"), []byte(repoPluginGoMod), 0o600))
	assert.NoError(t, os.WriteFile(filepath.Join(target, "main.go"), []byte(repoPluginSource), 0o600))

	repo, err := git.PlainInit(dir, false)
	assert.NoError(t, err)
	wt, err := repo.Worktree()
	assert.NoError(t, err)
	assert.NoError(t, wt.AddGlob("."))
	head, err := wt.Commit("plugin", &git.CommitOptions{
		Author: &object.Signature{Name: "autore", Email: "autore@example.com", When: time.Now()},
	})
	assert.NoError(t, err)
	_, err = repo.CreateTag("v1.0.0", head, nil)
	assert.NoError(t, err)

	return dir
}

// repoInstallService costruisce il servizio plugin con clone e storage locali.
func repoInstallService(t *testing.T) (*plugins.Service, *pluginhost.Registry) {
	t.Helper()
	logger.InitLogger()

	db := apriDB(t)
	assert.NoError(t, db.AutoMigrate(&model.InstalledPlugin{}))
	db.Unscoped().Where("name = ?", "repo-plugin").Delete(&model.InstalledPlugin{})

	registry := pluginhost.NewRegistry()
	t.Cleanup(registry.Close)

	// Questi test riguardano clone e build: il sandbox, che richiede root per
	// il chroot, è coperto in pluginhost e da TestInstallFromRepoSenzaRootfs.
	service := plugins.NewService(db, registry, t.TempDir()).
		WithSource(
			git_service.NewGitServiceImpl(t.TempDir()),
			file_manager.NewLocalFileServiceImpl(t.TempDir()),
		).
		WithAllowUnsandboxed(true).
		WithAllowLocalRepos(true)
	return service, registry
}
