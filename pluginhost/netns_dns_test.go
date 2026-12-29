package pluginhost

import (
	"net/netip"
	"strings"
	"testing"

	"go-va-continous-scanner/plugins/netguard"
)

// --- Parsing DNS (puro) -------------------------------------------------------

// queryDNS costruisce una query DNS per nome/tipo.
func queryDNS(nome string, tipo uint16) []byte {
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, lab := range strings.Split(nome, ".") {
		msg = append(msg, byte(len(lab)))
		msg = append(msg, lab...)
	}
	msg = append(msg, 0)
	msg = append(msg, byte(tipo>>8), byte(tipo))
	msg = append(msg, 0, 1) // class IN
	return msg
}

func TestNomeDomandaDNS(t *testing.T) {
	q := queryDNS("API.Example.COM", dnsTipoA)
	nome, ok := nomeDomandaDNS(q)
	if !ok || nome != "api.example.com" {
		t.Fatalf("nomeDomandaDNS = %q,%v; voluto api.example.com", nome, ok)
	}
	if _, ok := nomeDomandaDNS([]byte{1, 2, 3}); ok {
		t.Error("un messaggio troppo corto non deve dare un nome")
	}
}

func TestIndirizziRispostaDNS(t *testing.T) {
	// Risposta con una domanda (puntatore di compressione nell'answer) e due
	// record: un A e un AAAA.
	resp := queryDNS("host.example", dnsTipoA)
	resp[2] |= 0x80         // QR
	resp[6], resp[7] = 0, 2 // ANCOUNT = 2
	// Answer 1: name=puntatore a 0x000c, A 1.2.3.4
	resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
	// Answer 2: AAAA 2001:db8::1
	v6 := netip.MustParseAddr("2001:db8::1").As16()
	resp = append(resp, 0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16)
	resp = append(resp, v6[:]...)

	got := indirizziRispostaDNS(resp)
	if len(got) != 2 || got[0].String() != "1.2.3.4" || got[1].String() != "2001:db8::1" {
		t.Fatalf("indirizziRispostaDNS = %v; volevo [1.2.3.4 2001:db8::1]", got)
	}
	if n := indirizziRispostaDNS([]byte{0, 0}); n != nil {
		t.Error("un messaggio malformato deve dare una lista vuota")
	}
}

// TestIndirizzoAmmessoNetns verifica che il filtro condiviso dal forwarder DNS
// e dalla pre-risoluzione dei nomi esatti escluda esattamente ciò che netguard
// blocca sempre: metadata cloud e link-local a prescindere, reti private e
// loopback solo col blocco stretto. È la difesa contro l'SSRF-via-nome: un nome
// in ambito che risolve verso un IP vietato non deve entrare nel set nft.
func TestIndirizzoAmmessoNetns(t *testing.T) {
	ammessiSempre := []string{"93.184.216.34", "8.8.8.8", "2606:2800:220:1::1"}
	bloccatiSempre := []string{
		"169.254.169.254", // metadata cloud
		"100.100.100.200", // metadata Alibaba
		"fd00:ec2::254",   // metadata AWS IPv6
		"169.254.10.20",   // link-local
		"fe80::1",         // link-local IPv6
	}
	privati := []string{"10.1.2.3", "192.168.1.1", "127.0.0.1", "172.16.0.5"}

	controlla := func(t *testing.T, s string, atteso bool) {
		t.Helper()
		ip := netip.MustParseAddr(s)
		if got := indirizzoAmmessoNetns(ip); got != atteso {
			t.Fatalf("indirizzoAmmessoNetns(%s) = %v, atteso %v", s, got, atteso)
		}
	}

	t.Run("blocco_stretto_spento", func(t *testing.T) {
		t.Setenv(netguard.EnvBloccaPrivati, "")
		for _, s := range ammessiSempre {
			controlla(t, s, true)
		}
		for _, s := range bloccatiSempre {
			controlla(t, s, false)
		}
		// Senza blocco stretto le reti private sono ammesse (p.es. scan di LAN).
		for _, s := range privati {
			controlla(t, s, true)
		}
	})

	t.Run("blocco_stretto_acceso", func(t *testing.T) {
		t.Setenv(netguard.EnvBloccaPrivati, "1")
		for _, s := range ammessiSempre {
			controlla(t, s, true)
		}
		for _, s := range bloccatiSempre {
			controlla(t, s, false)
		}
		// Col blocco stretto anche private e loopback sono vietati.
		for _, s := range privati {
			controlla(t, s, false)
		}
	})
}
