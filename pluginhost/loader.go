package pluginhost

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go-va-continous-scanner/logger"
)

// LoadDir popola il registry dai plugin presenti in dir, best-effort:
//
//   - ogni file "*.so" viene caricato con il runtime .so (in-process, fidato);
//   - ogni file "*.wasm" viene caricato con il runtime WebAssembly (sandbox a
//     memoria lineare, senza WASI: solo plugin senza effetti);
//   - ogni file eseguibile che NON è un .so o .wasm viene caricato con il
//     runtime subprocess (isolato).
//
// I fallimenti di un singolo plugin vengono loggati e non bloccano il caricamento
// degli altri: un plugin malformato non deve impedire l'avvio dello scanner.
// Ritorna il numero di plugin caricati con successo.
//
// NOTA: questa scelta "so = fidato / subprocess = non fidato" è qui semplificata
// per convenzione di estensione. Nella fetta successiva il livello di fiducia
// diventa un attributo persistito nel registry (con firma dei plugin fidati).
func LoadDir(reg *Registry, dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		logger.LogInfo(fmt.Sprintf("nessun plugin caricato: directory %q non leggibile: %v", dir, err))
		return 0
	}

	loaded := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		path := filepath.Join(dir, de.Name())

		if strings.HasSuffix(de.Name(), ".so") {
			if loadOne(reg, func() (Runner, error) { return LoadSo(path) }, path) {
				loaded++
			}
			continue
		}

		if strings.HasSuffix(de.Name(), ".wasm") {
			if loadOne(reg, func() (Runner, error) { return LoadWasm(context.Background(), path) }, path) {
				loaded++
			}
			continue
		}

		info, err := de.Info()
		if err != nil || info.Mode()&0o111 == 0 {
			continue // non eseguibile: non è un plugin subprocess
		}
		if loadOne(reg, func() (Runner, error) { return LoadSubprocess(path) }, path) {
			loaded++
		}
	}
	return loaded
}

// LoadRunner carica un runner dal percorso indicato secondo il runtime scelto.
// È il punto d'ingresso usato dal servizio di installazione persistente.
//
// rootDir, se valorizzata, è il rootfs dedicato al plugin: contiene le sue
// dipendenze di sistema e il plugin viene eseguito lì dentro, isolato. Vale
// solo per il runtime subprocess: un plugin .so gira in-process e condivide per
// definizione l'ambiente dell'host, per questo è ammesso solo se fidato.
func LoadRunner(path string, rt Runtime, rootDir string) (Runner, error) {
	return LoadRunnerConCapabilities(path, rt, rootDir, nil)
}

// LoadRunnerConCapabilities è LoadRunner con le capability Linux concesse
// al plugin dall'amministratore (vedi capability.go): solo per il runtime
// subprocess, e solo con un rootfs. Un plugin .so gira nell'host e non ne
// riceve.
func LoadRunnerConCapabilities(path string, rt Runtime, rootDir string, caps []string) (Runner, error) {
	if len(caps) > 0 && rt != RuntimeSubprocess {
		return nil, &CapabilityError{"le capability si concedono solo ai plugin subprocess"}
	}
	switch rt {
	case RuntimeSo:
		if rootDir != "" {
			return nil, fmt.Errorf("un plugin .so gira in-process e non può essere isolato in un rootfs; usa il runtime subprocess")
		}
		r, err := LoadSo(path)
		if err != nil {
			return nil, err
		}
		return r, nil
	case RuntimeSubprocess:
		limits := DefaultLimits()
		limits.RootDir = rootDir
		limits.Capabilities = caps
		r, err := LoadSubprocessWithLimits(path, limits)
		if err != nil {
			return nil, err
		}
		return r, nil
	case RuntimeWasm:
		if rootDir != "" {
			return nil, fmt.Errorf("un plugin .wasm gira in una sandbox a memoria lineare, senza accesso al filesystem; non si isola in un rootfs")
		}
		r, err := LoadWasm(context.Background(), path)
		if err != nil {
			return nil, err
		}
		return r, nil
	default:
		return nil, fmt.Errorf("runtime plugin sconosciuto: %q", rt)
	}
}

// LoadRunnerConNetns è LoadRunnerConCapabilities che, dietro il flag
// PLUGIN_NETNS (NetnsGlobaleAttivo), dà al plugin un network namespace
// dedicato (netns.go). La modalità dipende da Manifest.RawNetwork, noto solo
// dopo l'handshake, mentre il netns va deciso prima della Start: per questo il
// caricamento fa prima un "load-probe" con NetnsOff per leggere il manifest e
// poi, se serve, riavvia il runner con la modalità risolta. override è la
// concessione per-plugin ("", "proxy", "ambito").
//
// A flag spento (il default), o per un .so, o senza rootfs, è identico a
// LoadRunnerConCapabilities: nessun probe, nessun riavvio, comportamento di
// sempre.
func LoadRunnerConNetns(path string, rt Runtime, rootDir string, caps []string, override string) (Runner, error) {
	if !NetnsGlobaleAttivo() || rt != RuntimeSubprocess || rootDir == "" {
		return LoadRunnerConCapabilities(path, rt, rootDir, caps)
	}
	// Load-probe: legge il manifest senza netns (nessuna rete del plugin gira
	// in questa finestra).
	probe, err := LoadRunnerConCapabilities(path, rt, rootDir, caps)
	if err != nil {
		return nil, err
	}
	mode := RisolviNetnsMode(true, probe.Manifest(), override)
	if mode == NetnsOff {
		return probe, nil
	}
	// NetnsProxy (plugin non-raw) o NetnsAmbito (scanner raw): si riavvia il
	// runner con il netns dedicato, scartato il probe usato solo per il manifest.
	_ = probe.Close()
	limits := DefaultLimits()
	limits.RootDir = rootDir
	limits.Capabilities = caps
	limits.NetnsMode = mode
	r, err := LoadSubprocessWithLimits(path, limits)
	if err != nil {
		return nil, fmt.Errorf("avvio del plugin %q con netns (%s): %w", path, mode, err)
	}
	return r, nil
}

func loadOne(reg *Registry, load func() (Runner, error), path string) bool {
	runner, err := load()
	if err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("caricamento plugin %q fallito", path))
		return false
	}
	entry, err := reg.Register(runner)
	if err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("registrazione plugin %q fallita", path))
		_ = runner.Close()
		return false
	}
	logger.LogInfo(fmt.Sprintf("plugin caricato: %s (runtime=%s)", entry.ID, entry.Runtime))
	return true
}
