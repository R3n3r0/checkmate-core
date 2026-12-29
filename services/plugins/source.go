package plugins

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/file_manager"
	"go-va-continous-scanner/services/git_service"
)

// maxConcurrentBuilds limita clone e compilazioni in parallelo: ognuna occupa
// CPU, memoria e disco, e senza un tetto bastano poche richieste concorrenti a
// install-repo per mettere in ginocchio lo scanner.
const maxConcurrentBuilds = 2

// RepoInstallOptions descrive l'installazione di un plugin a partire da un
// repository remoto.
type RepoInstallOptions struct {
	// RepoURL è l'URL del repository da clonare.
	RepoURL string
	// Tag e Branch selezionano il riferimento da clonare: va indicato
	// esattamente uno dei due.
	Tag    string
	Branch string
	// SubPath è il package da compilare dentro il repository. Vuoto = radice.
	SubPath string
	// RootFS è il nome del rootfs, sotto PLUGIN_DEPS_DIR, che contiene le
	// dipendenze di sistema del plugin. Vuoto = nessun rootfs, e allora un
	// plugin che dichiara Requires non verrà caricato.
	RootFS string
}

// WithSource abilita l'installazione di plugin da repository remoto, iniettando
// il servizio git (clone) e il file service (storage del binario prodotto).
func (s *Service) WithSource(git git_service.GitService, files file_manager.FileService) *Service {
	s.git = git
	s.files = files
	return s
}

// WithAllowLocalRepos ammette come repo_url anche percorsi locali e file://.
// Di default è false: un client che indica un percorso del server farebbe
// clonare e compilare qualunque repository presente sulla macchina. Serve ai
// test e allo sviluppo.
func (s *Service) WithAllowLocalRepos(allow bool) *Service {
	s.allowLocalRepos = allow
	return s
}

// InstallFromRepo clona un repository, compila il plugin e lo installa.
//
// Il plugin prodotto è SEMPRE untrusted e gira come subprocess: il binario
// nasce da codice di terze parti compilato al momento, quindi non esiste una
// firma da verificare e non può essere caricato in-process. È la stessa regola
// applicata altrove, resa qui non negoziabile.
//
// Gli errori restituiti sono pensati per il client: i dettagli di clone e
// compilazione (output del compilatore, errori di rete) vanno solo nei log.
func (s *Service) InstallFromRepo(ctx context.Context, opts RepoInstallOptions) (*model.InstalledPlugin, error) {
	if s.git == nil || s.files == nil {
		return nil, fmt.Errorf("installazione da repository non configurata")
	}
	if err := opts.validate(s.allowLocalRepos); err != nil {
		return nil, err
	}
	if err := s.requireSandbox(pluginhost.RuntimeSubprocess, model.TrustUntrusted, opts.RootFS); err != nil {
		return nil, err
	}
	repoLabel := redactURL(opts.RepoURL)

	select {
	case s.buildSem <- struct{}{}:
		defer func() { <-s.buildSem }()
	case <-ctx.Done():
		return nil, fmt.Errorf("installazione annullata in attesa di una build libera: %w", ctx.Err())
	}

	var (
		repoPath string
		err      error
	)
	if opts.Tag != "" {
		repoPath, err = s.git.CloneByTag(opts.RepoURL, opts.Tag)
	} else {
		repoPath, err = s.git.CloneByBranch(opts.RepoURL, opts.Branch)
	}
	if err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("clone di %s (%s) fallito", repoLabel, refLabel(opts)))
		return nil, fmt.Errorf("clone di %s (%s) fallito: repository non raggiungibile o riferimento inesistente", repoLabel, refLabel(opts))
	}
	// Il sorgente serve solo a produrre il binario: non va lasciato sul server.
	defer func() {
		if rmErr := s.git.RemoveRepoPath(repoPath); rmErr != nil {
			logger.LogErrorWithLine(rmErr, fmt.Sprintf("pulizia clone %q", repoPath))
		}
	}()

	if err := rejectSymlinks(repoPath); err != nil {
		return nil, err
	}

	buildDir, err := os.MkdirTemp("", "plugin-build")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(buildDir)

	binPath := filepath.Join(buildDir, "plugin")
	if err := buildPlugin(ctx, repoPath, opts.SubPath, binPath, buildCacheDir(buildDir)); err != nil {
		return nil, err
	}

	// Il binario compilato viene affidato al file service (locale o S3), così
	// sopravvive al riavvio e resta disponibile anche su più istanze.
	built, err := os.Open(binPath)
	if err != nil {
		return nil, err
	}
	objName, err := s.files.SaveFile(built, "")
	built.Close()
	if err != nil {
		return nil, fmt.Errorf("salvataggio del binario fallito: %w", err)
	}

	// Materializza l'oggetto in un percorso locale: il runtime subprocess deve
	// poterlo eseguire (con S3 questo scarica il file in locale).
	localPath, err := s.files.GetAbsoluteFilePath(objName)
	if err != nil {
		s.files.RemoveFile(objName)
		return nil, err
	}
	stored := model.InstalledPlugin{Path: localPath, StorageObject: objName}
	// Lo storage salva senza bit di esecuzione: senza questo il plugin non parte.
	if err := os.Chmod(localPath, 0o755); err != nil {
		s.removeStoredBinary(stored)
		return nil, fmt.Errorf("impostazione permessi di esecuzione: %w", err)
	}

	rec, err := s.install(localPath, installOpts{
		runtime:       pluginhost.RuntimeSubprocess,
		trust:         model.TrustUntrusted,
		rootFS:        opts.RootFS,
		storageObject: objName,
	})
	if err != nil {
		s.removeStoredBinary(stored)
		return nil, err
	}
	// Plugin già installato: il record esistente non usa il binario appena
	// salvato, che altrimenti resterebbe orfano nello storage.
	if rec == nil || rec.StorageObject != objName {
		s.removeStoredBinary(stored)
	}
	logger.LogInfo(fmt.Sprintf("plugin installato da %s (%s)", repoLabel, refLabel(opts)))
	return rec, nil
}

func refLabel(o RepoInstallOptions) string {
	if o.Tag != "" {
		return "tag " + o.Tag
	}
	return "branch " + o.Branch
}
