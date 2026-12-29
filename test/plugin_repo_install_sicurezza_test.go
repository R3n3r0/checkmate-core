package test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go-va-continous-scanner/services/plugins"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/assert"
)

// TestInstallFromRepoSenzaRootfs verifica che un plugin non fidato senza
// rootfs venga rifiutato, e prima di clonare o compilare: il repository qui
// è valido, quindi l'unica ragione del rifiuto è il sandbox mancante.
func TestInstallFromRepoSenzaRootfs(t *testing.T) {
	service, registry := repoInstallService(t)
	service.WithAllowUnsandboxed(false)
	repo := publishPluginRepo(t, "", true)

	_, err := service.InstallFromRepo(context.Background(), plugins.RepoInstallOptions{RepoURL: repo, Tag: "v1.0.0"})
	assert.ErrorContains(t, err, "rootfs")
	assert.False(t, registry.Has("repo-plugin@subprocess"))

	_, err = service.InstallFromRepo(context.Background(), plugins.RepoInstallOptions{RepoURL: repo, Tag: "v1.0.0", RootFS: "inesistente"})
	assert.Error(t, err, "un rootfs inesistente non deve essere accettato")
}

// TestInstallFromRepoURLNonAmmessi verifica che senza WithAllowLocalRepos
// install-repo accetti solo https://, e che le credenziali nell'URL non
// finiscano nell'errore restituito al client.
func TestInstallFromRepoURLNonAmmessi(t *testing.T) {
	service, registry := repoInstallService(t)
	service.WithAllowLocalRepos(false)
	locale := publishPluginRepo(t, "", true)

	for _, u := range []string{
		locale,
		"file://" + locale,
		"http://github.com/org/plugin.git",
		"ssh://git@github.com/org/plugin.git",
		"git@github.com:org/plugin.git",
		"https://utente:segreto@github.com/org/plugin.git",
	} {
		_, err := service.InstallFromRepo(context.Background(), plugins.RepoInstallOptions{RepoURL: u, Tag: "v1.0.0"})
		assert.Error(t, err, u)
		if err != nil {
			assert.NotContains(t, err.Error(), "segreto", u)
		}
	}
	assert.False(t, registry.Has("repo-plugin@subprocess"))
}

// TestInstallFromRepoRifiutaSymlink verifica che un repository con link
// simbolici venga rifiutato prima della compilazione: go build li seguirebbe
// e riporterebbe negli errori il contenuto di file dell'host.
func TestInstallFromRepoRifiutaSymlink(t *testing.T) {
	service, registry := repoInstallService(t)

	dir := t.TempDir()
	assert.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte(repoPluginGoMod), 0o600))
	assert.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte(repoPluginSource), 0o600))
	assert.NoError(t, os.Symlink("main.go", filepath.Join(dir, "collegamento.go")))
	repo, err := git.PlainInit(dir, false)
	assert.NoError(t, err)
	wt, err := repo.Worktree()
	assert.NoError(t, err)
	assert.NoError(t, wt.AddGlob("."))
	_, err = wt.Commit("con link", &git.CommitOptions{
		Author: &object.Signature{Name: "a", Email: "a@example.com", When: time.Now()},
	})
	assert.NoError(t, err)

	_, err = service.InstallFromRepo(context.Background(), plugins.RepoInstallOptions{RepoURL: dir, Branch: "master"})
	assert.ErrorContains(t, err, "link simbolico")
	assert.False(t, registry.Has("repo-plugin@subprocess"))
}

// TestInstallFromRepoSubPathInesistente verifica che un sub_path che non
// corrisponde a nulla nel repository venga segnalato con chiarezza.
func TestInstallFromRepoSubPathInesistente(t *testing.T) {
	service, _ := repoInstallService(t)
	source := publishPluginRepo(t, "", true)

	_, err := service.InstallFromRepo(context.Background(), plugins.RepoInstallOptions{
		RepoURL: source,
		Tag:     "v1.0.0",
		SubPath: "cartella/inesistente",
	})
	assert.Error(t, err)
}

// TestInstallFromRepoValidazione verifica che i parametri incoerenti o
// pericolosi vengano rifiutati prima di toccare rete e disco.
func TestInstallFromRepoValidazione(t *testing.T) {
	service, _ := repoInstallService(t)

	casi := []struct {
		nome string
		opts plugins.RepoInstallOptions
	}{
		{"url mancante", plugins.RepoInstallOptions{Tag: "v1"}},
		{"ne tag ne branch", plugins.RepoInstallOptions{RepoURL: "/tmp/x"}},
		{"tag e branch insieme", plugins.RepoInstallOptions{RepoURL: "/tmp/x", Tag: "v1", Branch: "main"}},
		{"sub_path assoluto", plugins.RepoInstallOptions{RepoURL: "/tmp/x", Tag: "v1", SubPath: "/etc"}},
		{"sub_path che evade", plugins.RepoInstallOptions{RepoURL: "/tmp/x", Tag: "v1", SubPath: "../../etc"}},
	}
	for _, c := range casi {
		t.Run(c.nome, func(t *testing.T) {
			_, err := service.InstallFromRepo(context.Background(), c.opts)
			assert.Error(t, err)
		})
	}
}

// TestInstallFromRepoSorgenteNonCompilabile verifica che una build fallita non
// registri nulla e non lasci residui.
func TestInstallFromRepoSorgenteNonCompilabile(t *testing.T) {
	service, registry := repoInstallService(t)

	dir := t.TempDir()
	assert.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte(repoPluginGoMod), 0o600))
	assert.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main() { non compila }\n"), 0o600))
	repo, err := git.PlainInit(dir, false)
	assert.NoError(t, err)
	wt, err := repo.Worktree()
	assert.NoError(t, err)
	assert.NoError(t, wt.AddGlob("."))
	_, err = wt.Commit("rotto", &git.CommitOptions{
		Author: &object.Signature{Name: "a", Email: "a@example.com", When: time.Now()},
	})
	assert.NoError(t, err)

	_, err = service.InstallFromRepo(context.Background(), plugins.RepoInstallOptions{
		RepoURL: dir,
		Branch:  "master",
	})
	assert.Error(t, err, "una compilazione fallita deve propagare l'errore")
	assert.False(t, registry.Has("repo-plugin@subprocess"))
	// L'output del compilatore resta nei log: al client arriva un errore
	// generico, senza percorsi del server né frammenti di sorgente.
	if err != nil {
		assert.NotContains(t, err.Error(), "main.go")
		assert.NotContains(t, err.Error(), "syntax error")
		assert.NotContains(t, err.Error(), "non compila")
	}
}
