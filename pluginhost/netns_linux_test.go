//go:build linux

package pluginhost

import (
	"os/exec"
	"slices"
	"syscall"
	"testing"
)

// Questi test sono Linux-only. Quelli che preparano davvero il netns (setns,
// lo up) richiedono privilegi (CAP_SYS_ADMIN/CAP_NET_ADMIN) e si saltano senza:
// il confinamento vero si prova in Docker. Quelli su predisponiNetns non
// richiedono privilegi (creano solo una pipe e impostano i cloneflags) e
// verificano il vincolo fermo: a NetnsOff il comando resta identico a oggi.

func cmdFinto() *exec.Cmd {
	c := exec.Command("/bin/true")
	c.SysProcAttr = &syscall.SysProcAttr{}
	return c
}

func TestPredisponiNetnsOffNonTocca(t *testing.T) {
	cmd := cmdFinto()
	lim := Limits{RootDir: t.TempDir(), NetnsMode: NetnsOff}
	h, err := predisponiNetns(cmd, lim)
	if err != nil {
		t.Fatalf("predisponiNetns off: %v", err)
	}
	if h != nil {
		t.Fatal("a NetnsOff non deve esserci alcun handle")
	}
	if cmd.SysProcAttr.Cloneflags&syscall.CLONE_NEWNET != 0 {
		t.Fatal("a NetnsOff non deve essere aggiunto CLONE_NEWNET")
	}
	if len(cmd.ExtraFiles) != 0 {
		t.Fatal("a NetnsOff non devono esserci ExtraFiles")
	}
}

func TestPredisponiNetnsAmbito(t *testing.T) {
	// NetnsAmbito (scanner raw): come NetnsProxy aggiunge CLONE_NEWNET e la pipe
	// di sincronizzazione, e nomina le risorse (veth, tabelle nft) della coppia.
	// Non richiede privilegi: predisponiNetns non tocca ancora la rete.
	cmd := cmdFinto()
	lim := Limits{RootDir: t.TempDir(), NetnsMode: NetnsAmbito}
	h, err := predisponiNetns(cmd, lim)
	if err != nil {
		t.Fatalf("predisponiNetns ambito: %v", err)
	}
	if h == nil {
		t.Fatal("a NetnsAmbito serve un handle")
	}
	defer h.teardown()

	if cmd.SysProcAttr.Cloneflags&syscall.CLONE_NEWNET == 0 {
		t.Error("a NetnsAmbito deve essere aggiunto CLONE_NEWNET")
	}
	if len(cmd.ExtraFiles) != 1 {
		t.Fatalf("attesa 1 ExtraFiles (pipe di sincronizzazione), trovate %d", len(cmd.ExtraFiles))
	}
	if !slices.Contains(cmd.Env, netnsModeEnv+"=ambito") {
		t.Errorf("manca %s=ambito nell'ambiente del trampolino: %v", netnsModeEnv, cmd.Env)
	}
	if h.vethHost == "" || h.vethPlug == "" || h.tabella == "" || h.nat == "" {
		t.Errorf("le risorse del netns-ambito non sono nominate: %+v", h)
	}
	// I nomi veth devono stare nel limite IFNAMSIZ (15 caratteri).
	if len(h.vethHost) > 15 || len(h.vethPlug) > 15 {
		t.Errorf("nome veth troppo lungo: %q / %q", h.vethHost, h.vethPlug)
	}
	// La sottorete è un /30 con gateway e plugin dentro di essa.
	if h.sub.Bits() != 30 || !h.sub.Contains(h.gw) || !h.sub.Contains(h.plug) || h.gw == h.plug {
		t.Errorf("sottorete /30 incoerente: sub=%v gw=%v plug=%v", h.sub, h.gw, h.plug)
	}
	// applicaAmbito su un handle non ancora configurato: con pid 0 e senza nft
	// reale non va eseguito qui (richiede privilegi/Docker). Verifichiamo solo
	// che su un handle di modalità diversa sia un no-op.
}

// TestApplicaAmbitoFuoriModalita verifica che applicaAmbito sia un no-op quando
// l'handle non è in modalità ambito (nessun privilegio richiesto).
func TestApplicaAmbitoFuoriModalita(t *testing.T) {
	h := &netnsHandle{mode: NetnsProxy}
	ripristina, err := h.applicaAmbito(nil)
	if err != nil || ripristina != nil {
		t.Fatalf("applicaAmbito fuori modalità ambito deve essere no-op: ripristina!=nil=%v, err=%v", ripristina != nil, err)
	}
}

func TestPredisponiNetnsSenzaRootfs(t *testing.T) {
	// Senza rootfs non c'è trampolino: niente netns.
	cmd := cmdFinto()
	h, err := predisponiNetns(cmd, Limits{NetnsMode: NetnsProxy})
	if err != nil {
		t.Fatalf("predisponiNetns senza rootfs: %v", err)
	}
	if h != nil {
		t.Fatal("senza rootfs non deve esserci netns")
	}
}

func TestPredisponiNetnsProxy(t *testing.T) {
	cmd := cmdFinto()
	lim := Limits{RootDir: t.TempDir(), NetnsMode: NetnsProxy}
	h, err := predisponiNetns(cmd, lim)
	if err != nil {
		t.Fatalf("predisponiNetns proxy: %v", err)
	}
	if h == nil {
		t.Fatal("a NetnsProxy serve un handle")
	}
	defer h.teardown()

	if cmd.SysProcAttr.Cloneflags&syscall.CLONE_NEWNET == 0 {
		t.Error("a NetnsProxy deve essere aggiunto CLONE_NEWNET")
	}
	if len(cmd.ExtraFiles) != 1 {
		t.Fatalf("attesa 1 ExtraFiles (pipe di sincronizzazione), trovate %d", len(cmd.ExtraFiles))
	}
	if !slices.Contains(cmd.Env, netnsModeEnv+"=proxy") {
		t.Errorf("manca %s=proxy nell'ambiente del trampolino: %v", netnsModeEnv, cmd.Env)
	}
	// Il primo ExtraFiles è fd 3 nel figlio.
	if !slices.Contains(cmd.Env, netnsFdEnv+"=3") {
		t.Errorf("manca %s=3 nell'ambiente del trampolino: %v", netnsFdEnv, cmd.Env)
	}
}
