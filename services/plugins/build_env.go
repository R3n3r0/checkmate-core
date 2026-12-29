package plugins

import (
	"os"
	"path/filepath"
	"runtime"
)

// buildCacheDir ritorna la directory usata come HOME e cache della build:
// persistente sotto la cache utente, così moduli e pacchetti già compilati non
// vengono rifatti a ogni installazione. Se la cache utente non è disponibile si
// ripiega su una directory dentro buildDir, rimossa a fine build.
//
// Non è la HOME dell'utente dello scanner: lì ci sono .netrc, .gitconfig e le
// credenziali che go userebbe per scaricare i moduli.
func buildCacheDir(buildDir string) string {
	if base, err := os.UserCacheDir(); err == nil {
		dir := filepath.Join(base, "go-va-continous-scanner", "plugin-build")
		if err := os.MkdirAll(dir, 0o700); err == nil {
			return dir
		}
	}
	return filepath.Join(buildDir, "home")
}

// buildEnvPassthrough sono le variabili dell'host che arrivano a go build se
// impostate: la configurazione di proxy e checksum dei moduli e quella di
// sistema senza cui la toolchain non funziona. Tutto il resto, a partire da
// DB_PASSWORD, MINIO_SECRET_KEY e le chiavi LLM, resta fuori.
var buildEnvPassthrough = []string{
	"PATH", "TMPDIR", "GOROOT",
	"GOPROXY", "GOSUMDB", "GOPRIVATE", "GONOPROXY", "GONOSUMDB", "GOFLAGS",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
}

// buildEnvWindows sono le variabili di sistema indispensabili su Windows.
var buildEnvWindows = []string{"SYSTEMROOT", "TEMP", "TMP", "PATHEXT", "COMSPEC"}

// buildEnv costruisce l'ambiente esplicito di go build.
//
// GOTOOLCHAIN=local impedisce che una direttiva toolchain nel go.mod del
// repository faccia scaricare ed eseguire un'altra toolchain; GOENV=off e
// GOWORK=off fanno ignorare file di configurazione e go.work, che potrebbero
// portare dentro la build moduli esterni al clone.
func buildEnv(cacheDir string) []string {
	env := []string{
		"HOME=" + cacheDir,
		"GOCACHE=" + filepath.Join(cacheDir, "gocache"),
		"GOPATH=" + filepath.Join(cacheDir, "gopath"),
		"GOMODCACHE=" + filepath.Join(cacheDir, "gopath", "pkg", "mod"),
		"CGO_ENABLED=0",
		"GOTOOLCHAIN=local",
		"GOENV=off",
		"GOWORK=off",
	}
	keys := buildEnvPassthrough
	if runtime.GOOS == "windows" {
		env = append(env, "USERPROFILE="+cacheDir, "LOCALAPPDATA="+cacheDir)
		keys = append(append([]string{}, keys...), buildEnvWindows...)
	}
	for _, k := range keys {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}
