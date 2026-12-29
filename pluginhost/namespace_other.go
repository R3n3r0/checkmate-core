//go:build unix && !linux

package pluginhost

import "syscall"

// sandboxCloneflags è un no-op fuori da Linux: i namespace non sono disponibili
// in modo portabile. Restano attivi il chroot sul rootfs del plugin,
// l'isolamento di process group e i timeout.
func sandboxCloneflags(attr *syscall.SysProcAttr) {}
