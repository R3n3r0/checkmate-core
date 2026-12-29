package git_service

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/go-git/go-billy/v5/osfs"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/cache"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/storage/filesystem"
	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugins/netguard"
)

// cloneTimeout limita la durata di un clone: il repository è indicato dal
// client e un server lento o ostile non deve tenere occupato lo scanner.
const cloneTimeout = 2 * time.Minute

// Il clone parte verso un URL scelto dal client: passa dalla stessa difesa
// SSRF dei plugin, così un install-repo verso i metadata del cloud (o, con
// NETGUARD_BLOCK_PRIVATE, verso la rete interna) fallisce alla connessione,
// anche se ci arriva con un redirect o un DNS che cambia risposta.
func init() {
	c := netguard.Client(0)
	client.InstallProtocol("https", githttp.NewClient(c))
	client.InstallProtocol("http", githttp.NewClient(c))
}

type GitServiceImpl struct {
	BaseLocalPath string
}

func (g GitServiceImpl) RemoveRepoPath(repoPath string) error {
	err := os.RemoveAll(repoPath)
	if err != nil {
		return err
	}
	return nil
}

func (g GitServiceImpl) CloneByTag(repo string, tag string) (repoPath string, err error) {
	return g.clone(repo, plumbing.NewTagReferenceName(tag))
}

func (g GitServiceImpl) CloneByBranch(repo string, Branch string) (repoPath string, err error) {
	return g.clone(repo, plumbing.NewBranchReferenceName(Branch))
}

// clone scarica solo il riferimento richiesto, senza storia (Depth 1) né altri
// branch e tag: per compilare serve solo l'ultimo albero, e meno dati si
// scaricano da un repository di terze parti meglio è.
//
// Worktree e .git usano un filesystem "bound" (osfs.WithBoundOS): i link
// simbolici del repository non vengono seguiti fuori dalla directory del clone
// durante il checkout. Il chiamante deve comunque rifiutare un clone che ne
// contiene, prima di darlo in pasto a strumenti che li seguirebbero.
func (g GitServiceImpl) clone(repo string, ref plumbing.ReferenceName) (string, error) {
	// Il filesystem bound rifiuta percorsi che passano da un link simbolico,
	// anche nella base: su macOS la temp dir (/var/folders) lo è.
	base, err := filepath.EvalSymlinks(g.BaseLocalPath)
	if err != nil {
		return "", err
	}
	destinationPath := filepath.Join(base, helper.UniqueString(25)+"-clone")
	// Controlla se la directory esiste già
	if _, err := os.Stat(destinationPath); !os.IsNotExist(err) {
		logger.LogErrorWithLine(err, "clone destination path already exists")
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), cloneTimeout)
	defer cancel()

	wt := osfs.New(destinationPath, osfs.WithBoundOS())
	dot, err := wt.Chroot(git.GitDirName)
	if err != nil {
		return "", err
	}
	storer := filesystem.NewStorage(dot, cache.NewObjectLRUDefault())

	// Progress resta nil: i messaggi "remote:" li sceglie il server remoto e
	// non devono finire sullo stdout dello scanner.
	_, err = git.CloneContext(ctx, storer, wt, &git.CloneOptions{
		URL:           repo,
		ReferenceName: ref,
		SingleBranch:  true,
		Depth:         1,
		Tags:          git.NoTags,
	})
	if err != nil {
		_ = os.RemoveAll(destinationPath)
		logger.LogErrorWithLine(err, "clone repository failed")
		return "", err
	}
	return destinationPath, nil
}

func NewGitServiceImpl(baseLocalPath string) GitService {
	return &GitServiceImpl{BaseLocalPath: baseLocalPath}
}
