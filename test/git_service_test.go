package test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/assert"
	"go-va-continous-scanner/services/git_service"
)

// buildSourceRepo crea un repository git locale con un tag e un branch, così i
// test del git service non dipendono dalla rete né da un host remoto.
func buildSourceRepo(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	repo, err := git.PlainInit(dir, false)
	assert.NoError(t, err)

	wt, err := repo.Worktree()
	assert.NoError(t, err)

	sign := &object.Signature{Name: "test", Email: "test@example.com", When: time.Now()}

	assert.NoError(t, os.WriteFile(filepath.Join(dir, "README.md"), []byte("sorgente\n"), 0o600))
	_, err = wt.Add("README.md")
	assert.NoError(t, err)
	head, err := wt.Commit("primo commit", &git.CommitOptions{Author: sign})
	assert.NoError(t, err)

	_, err = repo.CreateTag("v1.0.0", head, nil)
	assert.NoError(t, err)

	// Un secondo commit su un branch dedicato, per distinguerlo dal tag.
	assert.NoError(t, wt.Checkout(&git.CheckoutOptions{
		Branch: plumbing.NewBranchReferenceName("feature"),
		Create: true,
	}))
	assert.NoError(t, os.WriteFile(filepath.Join(dir, "FEATURE.md"), []byte("solo sul branch\n"), 0o600))
	_, err = wt.Add("FEATURE.md")
	assert.NoError(t, err)
	_, err = wt.Commit("commit di branch", &git.CommitOptions{Author: sign})
	assert.NoError(t, err)

	return dir
}

// TestGitServiceCloneByTag verifica il clone di un tag e la successiva pulizia
// della directory di lavoro.
func TestGitServiceCloneByTag(t *testing.T) {
	source := buildSourceRepo(t)
	service := git_service.NewGitServiceImpl(t.TempDir())

	repoPath, err := service.CloneByTag(source, "v1.0.0")
	assert.NoError(t, err)

	info, err := os.Stat(repoPath)
	assert.NoError(t, err)
	assert.True(t, info.IsDir(), "il clone deve essere una directory")

	// Il tag punta al primo commit: il file del branch non deve esserci.
	assert.FileExists(t, filepath.Join(repoPath, "README.md"))
	assert.NoFileExists(t, filepath.Join(repoPath, "FEATURE.md"))

	assert.NoError(t, service.RemoveRepoPath(repoPath))
	_, err = os.Stat(repoPath)
	assert.True(t, os.IsNotExist(err), "la directory del clone deve essere rimossa")
}

// TestGitServiceCloneByBranch verifica il clone di un branch specifico.
func TestGitServiceCloneByBranch(t *testing.T) {
	source := buildSourceRepo(t)
	service := git_service.NewGitServiceImpl(t.TempDir())

	repoPath, err := service.CloneByBranch(source, "feature")
	assert.NoError(t, err)

	// Sul branch ci sono entrambi i file.
	assert.FileExists(t, filepath.Join(repoPath, "README.md"))
	assert.FileExists(t, filepath.Join(repoPath, "FEATURE.md"))

	// Il clone è shallow: il branch ha due commit, ne deve arrivare uno solo.
	cloned, err := git.PlainOpen(repoPath)
	assert.NoError(t, err)
	if err == nil {
		iter, err := cloned.Log(&git.LogOptions{})
		assert.NoError(t, err)
		commits := 0
		_ = iter.ForEach(func(*object.Commit) error { commits++; return nil })
		assert.Equal(t, 1, commits, "il clone deve contenere solo l'ultimo commit")
	}

	assert.NoError(t, service.RemoveRepoPath(repoPath))
}

// TestGitServiceCloneUnknownRef verifica che un riferimento inesistente venga
// segnalato come errore invece di lasciare in giro un clone a metà.
func TestGitServiceCloneUnknownRef(t *testing.T) {
	source := buildSourceRepo(t)
	base := t.TempDir()
	service := git_service.NewGitServiceImpl(base)

	_, err := service.CloneByTag(source, "tag-inesistente")
	assert.Error(t, err, "un tag inesistente deve produrre un errore")

	_, err = service.CloneByBranch(source, "branch-inesistente")
	assert.Error(t, err, "un branch inesistente deve produrre un errore")
}
