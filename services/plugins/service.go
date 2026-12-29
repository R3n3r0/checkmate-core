// Package plugins gestisce il ciclo di vita dei plugin installati in modo
// persistente: installazione, disinstallazione e caricamento all'avvio.
//
// Il database (model.InstalledPlugin) è la fonte di verità: all'avvio tutti i
// plugin abilitati vengono ricaricati nel registry in-memory. L'installazione
// applica la regola di sicurezza discussa: solo i plugin "trusted" possono
// girare in-process come .so; i plugin "untrusted" (installabili a runtime da
// terze parti) sono forzati a girare isolati come subprocess.
package plugins

import (
	"fmt"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/file_manager"
	"go-va-continous-scanner/services/git_service"

	"gorm.io/gorm"
)

// Loader carica un runner da un percorso e runtime, eventualmente dentro il
// rootfs dedicato al plugin. È iniettabile per poter testare il servizio senza
// binari reali.
type Loader func(path string, rt pluginhost.Runtime, rootDir string) (pluginhost.Runner, error)

// Service installa, disinstalla e carica i plugin.
type Service struct {
	db         *gorm.DB
	registry   *pluginhost.Registry
	installDir string // dove vengono copiati i binari caricati via upload
	depsDir    string // radice dei rootfs per plugin (dipendenze di sistema)
	load       Loader
	loadCaps   CapLoader   // come load, con le capability concesse (capabilities.go)
	loadNetns  NetnsLoader // come loadCaps, con il netns per esecuzione (dietro PLUGIN_NETNS)
	verifier   *Verifier   // chiavi fidate per la verifica delle firme (può essere nil)

	// allowUnsandboxed ammette, per i plugin non fidati installati via API,
	// l'esecuzione senza rootfs. Di default è false: vedi requireSandbox.
	allowUnsandboxed bool
	// allowLocalRepos ammette percorsi locali e file:// come repo_url.
	allowLocalRepos bool
	// buildSem limita clone e compilazioni concorrenti di install-repo.
	buildSem chan struct{}

	// Installazione da sorgente remota (può essere nil: la funzionalità è
	// semplicemente non disponibile).
	git   git_service.GitService
	files file_manager.FileService
}

func NewService(db *gorm.DB, registry *pluginhost.Registry, installDir string) *Service {
	return &Service{
		db:         db,
		registry:   registry,
		installDir: installDir,
		load:       pluginhost.LoadRunner,
		loadCaps:   pluginhost.LoadRunnerConCapabilities,
		loadNetns:  pluginhost.LoadRunnerConNetns,
		buildSem:   make(chan struct{}, maxConcurrentBuilds),
	}
}

// WithDepsDir configura la radice dei rootfs per plugin: la directory sotto cui
// l'operatore prepara le dipendenze di sistema di ciascun plugin.
func (s *Service) WithDepsDir(dir string) *Service {
	s.depsDir = dir
	return s
}

// rootDirFor risolve il rootfs di un plugin dal nome dichiarato
// all'installazione. Ritorna errore se il rootfs è stato richiesto ma non
// esiste: meglio rifiutare che eseguire senza l'isolamento promesso.
func (s *Service) rootDirFor(rootFS string) (string, error) {
	if rootFS == "" {
		return "", nil
	}
	if !pluginhost.ValidRootfsName(rootFS) {
		return "", fmt.Errorf("nome rootfs %q non valido: usa lettere, cifre e . _ @ - (senza iniziare con un punto)", rootFS)
	}
	if s.depsDir == "" {
		return "", fmt.Errorf("rootfs %q richiesto ma nessuna directory delle dipendenze è configurata (PLUGIN_DEPS_DIR)", rootFS)
	}
	dir := pluginhost.RootDirFor(s.depsDir, rootFS)
	if dir == "" {
		return "", fmt.Errorf("rootfs %q non trovato sotto %q: preparalo con le dipendenze del plugin", rootFS, s.depsDir)
	}
	return dir, nil
}

// WithAllowUnsandboxed ammette i plugin non fidati senza rootfs. Serve in
// sviluppo, dove l'host di solito non è root e il chroot non è disponibile.
func (s *Service) WithAllowUnsandboxed(allow bool) *Service {
	s.allowUnsandboxed = allow
	return s
}

// requireSandbox rifiuta un plugin non fidato installato via API se non ha un
// rootfs in cui girare. Senza rootfs un subprocess ha solo il process group:
// legge il filesystem, il database e la rete dell'host con i permessi dello
// scanner. Il caricamento stesso esegue il plugin (per leggerne il manifest),
// quindi il controllo va fatto prima, e per install-repo prima ancora di
// clonare e compilare.
//
// I plugin messi dall'operatore in PLUGIN_DIR non passano di qui: li ha scelti
// chi amministra la macchina.
func (s *Service) requireSandbox(rt pluginhost.Runtime, trust model.PluginTrust, rootFS string) error {
	if rt != pluginhost.RuntimeSubprocess || trust == model.TrustTrusted || s.allowUnsandboxed {
		return nil
	}
	if rootFS == "" {
		return fmt.Errorf("un plugin untrusted deve girare in un rootfs: indica \"rootfs\" " +
			"(un rootfs vuoto basta per un binario statico: scripts/plugin-rootfs.sh <nome>), " +
			"oppure imposta PLUGIN_ALLOW_UNSANDBOXED=1 solo in sviluppo")
	}
	_, err := s.rootDirFor(rootFS)
	return err
}

// WithLoader sostituisce il loader (usato nei test).
func (s *Service) WithLoader(l Loader) *Service {
	s.load = l
	return s
}

// WithVerifier configura il verificatore di firme usato dal percorso di
// installazione remoto (upload).
func (s *Service) WithVerifier(v *Verifier) *Service {
	s.verifier = v
	return s
}
