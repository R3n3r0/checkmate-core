package pluginhost

import (
	"errors"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestNormalizzaCapabilities(t *testing.T) {
	got, err := NormalizzaCapabilities([]string{" net_raw", "CAP_NET_BIND_SERVICE", "cap_net_raw"})
	if err != nil || strings.Join(got, ",") != "CAP_NET_BIND_SERVICE,CAP_NET_RAW" {
		t.Fatalf("normalizzazione: %v %v", got, err)
	}
	var ce *CapabilityError
	for _, c := range []string{"CAP_SYS_ADMIN", "CAP_NET_ADMIN", "sys_ptrace", "CAP_SETUID", "", "CAP_ALL"} {
		if _, err := NormalizzaCapabilities([]string{c}); !errors.As(err, &ce) {
			t.Errorf("%q accettata", c)
		}
	}
	troppe := make([]string, maxCapabilities+1)
	for i := range troppe {
		troppe[i] = "CAP_NET_RAW"
	}
	if _, err := NormalizzaCapabilities(troppe); err == nil {
		t.Error("troppe capability accettate")
	}
	if got, err := NormalizzaCapabilities(nil); err != nil || len(got) != 0 {
		t.Fatalf("elenco vuoto: %v %v", got, err)
	}
	if strings.Join(CapabilitaConcedibili(), ",") != "CAP_NET_BIND_SERVICE,CAP_NET_RAW" {
		t.Fatalf("concedibili: %v", CapabilitaConcedibili())
	}
}

func TestCapabilitiesDichiarateEVerificate(t *testing.T) {
	m := plugincontract.Manifest{Name: "p", Capabilities: []string{"CAP_NET_RAW"}}
	if err := capabilitiesDichiarate(Limits{Capabilities: []string{"net_raw"}}, m); err != nil {
		t.Fatalf("concessa e dichiarata: %v", err)
	}
	if err := capabilitiesDichiarate(Limits{Capabilities: []string{"CAP_NET_BIND_SERVICE"}}, m); err == nil {
		t.Fatal("concessa ma non dichiarata")
	}
	if err := capabilitiesDichiarate(Limits{}, plugincontract.Manifest{Capabilities: []string{"CAP_SYS_ADMIN"}}); err != nil {
		t.Fatal("senza concessioni il manifest non conta qui (lo controlla l'installazione)")
	}
	if err := verificaCapabilities(Limits{Capabilities: []string{"CAP_NET_RAW"}}); err == nil {
		t.Fatal("capability senza rootfs")
	}
	if err := verificaCapabilities(Limits{Capabilities: []string{"CAP_NET_RAW"}, RootDir: "/tmp/x"}); err != nil {
		t.Fatalf("capability con rootfs: %v", err)
	}
	if err := verificaCapabilities(Limits{}); err != nil {
		t.Fatal(err)
	}
}
