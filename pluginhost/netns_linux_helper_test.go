//go:build linux

package pluginhost

import (
	"encoding/hex"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// TestAllocaSottorete verifica che blocchi /30 consecutivi non si sovrappongano
// e che gateway e plugin stiano nella sottorete. Nessun privilegio.
func TestAllocaSottorete(t *testing.T) {
	visti := map[string]bool{}
	for i := 0; i < 100; i++ {
		sub, gw, plug := allocaSottorete()
		if sub.Bits() != 30 {
			t.Fatalf("attesa una /30, trovata %v", sub)
		}
		if !sub.Contains(gw) || !sub.Contains(plug) || gw == plug {
			t.Fatalf("gw/plug fuori dalla sottorete: sub=%v gw=%v plug=%v", sub, gw, plug)
		}
		if visti[sub.String()] {
			t.Fatalf("sottorete %v riutilizzata entro 100 allocazioni", sub)
		}
		visti[sub.String()] = true
	}
}

// TestMasqueradeNft verifica la forma del ruleset del NAT lato container.
func TestMasqueradeNft(t *testing.T) {
	rs := masqueradeNft("checkmate_nat_x", netip.MustParsePrefix("10.201.0.0/30"))
	for _, atteso := range []string{
		"table ip checkmate_nat_x",
		"delete table ip checkmate_nat_x",
		"type nat hook postrouting",
		"ip saddr 10.201.0.0/30 masquerade",
	} {
		if !strings.Contains(rs, atteso) {
			t.Errorf("masqueradeNft: manca %q in:\n%s", atteso, rs)
		}
	}
}

// TestTokenNetns verifica che i token siano esadecimali e abbastanza lunghi per
// nomi veth/tabelle distinti.
func TestTokenNetns(t *testing.T) {
	a, b := tokenNetns(), tokenNetns()
	if len(a) < 8 || a == b {
		t.Fatalf("token non distinti o troppo corti: %q %q", a, b)
	}
	if _, err := hex.DecodeString(a); err != nil {
		t.Fatalf("token non esadecimale: %q (%v)", a, err)
	}
}

// TestConNetnsProprioNetns esercita il giro setns verso il netns del processo
// corrente (no-op funzionale) più il controllo di lo. Richiede CAP_SYS_ADMIN:
// senza, si salta. In Docker (host con SYS_ADMIN) verifica il percorso reale.
func TestConNetnsProprioNetns(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("richiede privilegi (CAP_SYS_ADMIN per setns): si prova in Docker")
	}
	entrato := false
	err := conNetns(os.Getpid(), func() error {
		entrato = true
		// lo nel netns del container è già su: portaLoUp è un no-op, ma esercita
		// InterfaceByName e il percorso netlink quando serve.
		return portaLoUp()
	})
	if err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("privilegi insufficienti per setns/netlink: %v", err)
		}
		t.Fatalf("conNetns sul proprio netns: %v", err)
	}
	if !entrato {
		t.Fatal("la funzione non è stata eseguita dentro conNetns")
	}
}
