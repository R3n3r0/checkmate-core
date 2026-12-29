//go:build linux && !amd64 && !arm64

package pluginhost

// Su architetture diverse da amd64 e arm64 il filtro non è definito: chi ci
// gira deve disattivarlo esplicitamente con PLUGIN_SECCOMP=0.
const (
	seccompSupported  = false
	seccompArch       = 0
	seccompSyscallBit = 0
)

var seccompDeniedArch []uintptr
