package pluginhost

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"go-va-continous-scanner/services/policy"
)

// --- Traduzione ambito → nft (puro, senza privilegi) --------------------------

// modelliDa legge le voci con le stesse opzioni del perimetro: la semantica è
// quella di netguard/policy, non duplicata.
func modelliDa(t *testing.T, voci ...string) []policy.Modello {
	t.Helper()
	var out []policy.Modello
	for _, v := range voci {
		m, err := policy.ParseModello(v, policy.OpzioniPerimetro)
		if err != nil {
			t.Fatalf("voce %q non valida per il perimetro: %v", v, err)
		}
		out = append(out, m)
	}
	return out
}

func TestTraduciAmbitoNft(t *testing.T) {
	// Resolver fittizio: nessun DNS reale, nessun privilegio.
	resolve := func(nome string) ([]net.IP, error) {
		switch nome {
		case "api.example.com":
			return []net.IP{net.ParseIP("203.0.113.9"), net.ParseIP("2001:db8::9")}, nil
		case "vuoto.example.com":
			return nil, nil
		case "errore.example.com":
			return nil, fmt.Errorf("SERVFAIL")
		}
		return nil, fmt.Errorf("sconosciuto")
	}

	modelli := modelliDa(t,
		"198.51.100.4",        // IP letterale v4
		"::ffff:198.51.100.5", // IPv4-mapped → deve ridursi a v4
		"2001:db8::1",         // IP letterale v6
		"203.0.113.0/24",      // rete v4
		"2001:db8:abcd::/112", // rete v6
		"api.example.com",     // nome → risolto (v4+v6)
		"*.interni.example",   // wildcard → delegata al forwarder
		"vuoto.example.com",   // nome senza IP → scartato
		"errore.example.com",  // nome che non risolve → scartato
	)
	r := TraduciAmbitoNft(modelli, resolve)

	vuoleV4 := []string{"198.51.100.4", "198.51.100.5", "203.0.113.9"}
	gotV4 := addrStr(r.V4)
	if !slices.Equal(gotV4, vuoleV4) {
		t.Errorf("V4 = %v, voluto %v", gotV4, vuoleV4)
	}
	// L'IPv4-mapped è ridotto a v4, coerente con netguard (Unmap): non deve
	// comparire fra i v6.
	vuoleV6 := []string{"2001:db8::1", "2001:db8::9"}
	gotV6 := addrStr(r.V6)
	if !slices.Equal(gotV6, vuoleV6) {
		t.Errorf("V6 = %v, voluto %v", gotV6, vuoleV6)
	}
	if got := prefStr(r.Reti4); !slices.Equal(got, []string{"203.0.113.0/24"}) {
		t.Errorf("Reti4 = %v", got)
	}
	if got := prefStr(r.Reti6); !slices.Equal(got, []string{"2001:db8:abcd::/112"}) {
		t.Errorf("Reti6 = %v", got)
	}
	if !slices.Equal(r.Wildcard, []string{"*.interni.example"}) {
		t.Errorf("Wildcard = %v", r.Wildcard)
	}
	if !slices.Equal(r.Scartate, []string{"errore.example.com", "vuoto.example.com"}) {
		t.Errorf("Scartate = %v", r.Scartate)
	}

	// Un IP fuori ambito non deve entrare nel set.
	for _, a := range append(append([]netip.Addr{}, r.V4...), r.V6...) {
		if a.String() == "192.0.2.123" {
			t.Fatal("un IP mai citato è finito nel set")
		}
	}
}

// TestTraduciAmbitoNftSenzaResolver: senza resolver i nomi esatti non si
// pre-risolvono (restano fra le scartate, poi gestiti dal forwarder DNS).
func TestTraduciAmbitoNftSenzaResolver(t *testing.T) {
	r := TraduciAmbitoNft(modelliDa(t, "api.example.com", "198.51.100.4"), nil)
	if got := addrStr(r.V4); !slices.Equal(got, []string{"198.51.100.4"}) {
		t.Errorf("V4 = %v, voluto solo l'IP letterale", got)
	}
	if !slices.Equal(r.Scartate, []string{"api.example.com"}) {
		t.Errorf("Scartate = %v, voluto il nome non risolto", r.Scartate)
	}
}

func TestGeneraRulesetNft(t *testing.T) {
	r := TraduciAmbitoNft(modelliDa(t, "198.51.100.4", "203.0.113.0/24"), nil)

	// Applica: policy drop, loopback e set consentiti.
	rs := generaRulesetNft("checkmate_test", true, r)
	for _, atteso := range []string{
		"table inet checkmate_test",
		"delete table inet checkmate_test",
		"policy drop;",
		"oif \"lo\" accept",
		"198.51.100.4",
		"203.0.113.0/24",
		"ip daddr @consentiti_v4 accept",
		"flags interval,timeout",
	} {
		if !strings.Contains(rs, atteso) {
			t.Errorf("ruleset applica: manca %q in:\n%s", atteso, rs)
		}
	}

	// Senza enforcement (nessun ambito): policy accept, nessuna regola di set.
	rsOff := generaRulesetNft("checkmate_test", false, RegoleNft{})
	if !strings.Contains(rsOff, "policy accept;") {
		t.Errorf("ruleset non-applica: attesa policy accept:\n%s", rsOff)
	}
	if strings.Contains(rsOff, "@consentiti_v4 accept") {
		t.Errorf("ruleset non-applica: non deve restringere al set:\n%s", rsOff)
	}
}

func TestVuote(t *testing.T) {
	if !(RegoleNft{}).Vuote() {
		t.Error("RegoleNft zero deve essere vuoto")
	}
	if (RegoleNft{V4: []netip.Addr{netip.MustParseAddr("1.2.3.4")}}).Vuote() {
		t.Error("RegoleNft con un IP non è vuoto")
	}
}

func addrStr(s []netip.Addr) []string {
	out := make([]string, len(s))
	for i, a := range s {
		out[i] = a.String()
	}
	return out
}

func prefStr(s []netip.Prefix) []string {
	out := make([]string, len(s))
	for i, p := range s {
		out[i] = p.String()
	}
	return out
}
