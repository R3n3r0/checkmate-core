//go:build linux

package pluginhost

import "testing"

func TestCapsNelTrampolino(t *testing.T) {
	s, err := encodeCaps([]string{"CAP_NET_RAW", "net_bind_service"})
	if err != nil || s != "10,13" {
		t.Fatalf("encode: %q %v", s, err)
	}
	caps, err := decodeCaps(s)
	if err != nil || len(caps) != 2 || caps[0] != 10 || caps[1] != 13 {
		t.Fatalf("decode: %v %v", caps, err)
	}
	for _, s := range []string{"21", "10,x", "-1", "999"} {
		if _, err := decodeCaps(s); err == nil {
			t.Errorf("%q accettato dal trampolino", s)
		}
	}
	if caps, err := decodeCaps(""); err != nil || caps != nil {
		t.Fatal("vuoto = nessuna capability")
	}
}
