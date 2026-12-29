//go:build linux

package pluginhost

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"go-va-continous-scanner/logger"
)

// Con CAP_NET_BIND_SERVICE concessa il plugin, nobody, ascolta sulla 137 e ha
// solo quella capability, anche nel bounding set; CAP_NET_RAW, non concessa,
// resta negata. Senza concessione la stessa sonda non ascolta.
func TestCapabilityConcessaSoloAlPlugin(t *testing.T) {
	logger.InitLogger()
	requireIsolation(t)
	bin := capProbe(t, `"CAP_NET_BIND_SERVICE"`)

	// Docker abbassa ip_unprivileged_port_start a 0 nel netns del container:
	// lì la 137 si apre anche senza capability, e conta solo CapEff.
	portaLibera := false
	if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_unprivileged_port_start"); err == nil {
		n, err := strconv.Atoi(strings.TrimSpace(string(b)))
		portaLibera = err == nil && n <= 137
	}

	limits := limitiCap(t)
	data := runCapProbe(t, bin, limits)
	if data["CapEff"] != "0000000000000000" || (!portaLibera && data["bind137"] == "ok") {
		t.Fatalf("senza concessione: bind137=%v CapEff=%v", data["bind137"], data["CapEff"])
	}
	if data["raw"] == "ok" {
		t.Fatal("senza concessione il socket raw deve essere negato")
	}

	limits.Capabilities = []string{"net_bind_service"}
	data = runCapProbe(t, bin, limits)
	if data["uid"] != float64(nobodyID) {
		t.Fatalf("il plugin deve restare nobody: uid %v", data["uid"])
	}
	if data["bind137"] != "ok" {
		t.Fatalf("con CAP_NET_BIND_SERVICE la 137 deve aprirsi: %v", data["bind137"])
	}
	if data["raw"] == "ok" {
		t.Fatal("CAP_NET_RAW non è concessa: il socket raw deve essere negato")
	}
	const soloBind = "0000000000000400" // bit 10
	for _, k := range []string{"CapEff", "CapPrm", "CapAmb"} {
		if data[k] != soloBind {
			t.Errorf("%s = %v, atteso %s", k, data[k], soloBind)
		}
	}
	// Il bounding set si restringe solo se l'host ha CAP_SETPCAP: il
	// container di compose (cap_drop: ALL) non ce l'ha, e lì basta
	// no_new_privs (vedi restringiBounding).
	if hostHaSetpcap(t) && data["CapBnd"] != soloBind {
		t.Errorf("CapBnd = %v, atteso %s", data["CapBnd"], soloBind)
	}
}

// hostHaSetpcap dice se il processo dei test ha CAP_SETPCAP (bit 8) in
// effective.
func hostHaSetpcap(t *testing.T) bool {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && n&(1<<8) != 0
		}
	}
	return false
}

// Una capability concessa ma non dichiarata dal manifest ferma il plugin
// all'handshake.
func TestCapabilityNonDichiarataRifiutata(t *testing.T) {
	logger.InitLogger()
	requireIsolation(t)
	// La sonda chiede CAP_NET_RAW, le si concede CAP_NET_BIND_SERVICE: quella
	// che anche un container con cap_drop: ALL può avere.
	bin := capProbe(t, `"CAP_NET_RAW"`)
	limits := limitiCap(t)
	limits.Capabilities = []string{"CAP_NET_BIND_SERVICE"}
	_, err := LoadSubprocessWithLimits(bin, limits)
	var ce *CapabilityError
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "non dichiara") {
		t.Fatalf("atteso un CapabilityError, ottenuto %v", err)
	}
}

// Fuori dall'elenco, o senza rootfs, il plugin non parte nemmeno.
func TestCapabilityFuoriElencoONoRootfs(t *testing.T) {
	logger.InitLogger()
	bin := capProbe(t, `"CAP_NET_BIND_SERVICE"`)
	limits := DefaultLimits()
	limits.Capabilities = []string{"CAP_NET_BIND_SERVICE"}
	var ce *CapabilityError
	if _, err := LoadSubprocessWithLimits(bin, limits); !errors.As(err, &ce) || !strings.Contains(err.Error(), "rootfs") {
		t.Fatalf("senza rootfs: %v", err)
	}
	limits.RootDir = t.TempDir()
	limits.Capabilities = []string{"CAP_SYS_ADMIN"}
	if _, err := LoadSubprocessWithLimits(bin, limits); !errors.As(err, &ce) {
		t.Fatalf("CAP_SYS_ADMIN: %v", err)
	}
}
