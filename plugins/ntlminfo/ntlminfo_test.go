package ntlminfo

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugins/eol"
)

func TestNegotiate(t *testing.T) {
	m := Negotiate()
	if !bytes.HasPrefix(m, Firma) || binary.LittleEndian.Uint32(m[8:12]) != 1 || len(m) != 40 {
		t.Fatalf("NEGOTIATE malformato: %x", m)
	}
	f := binary.LittleEndian.Uint32(m[12:16])
	if f&FlagTargetInfo == 0 || f&FlagVersione == 0 || f&FlagUnicode == 0 {
		t.Fatalf("flag: %08x", f)
	}
}

func TestAuthenticateAnonimo(t *testing.T) {
	m := AuthenticateAnonimo()
	if binary.LittleEndian.Uint32(m[8:12]) != 3 {
		t.Fatalf("tipo: %x", m[8:12])
	}
	// LM di un byte, tutto il resto vuoto.
	if binary.LittleEndian.Uint16(m[12:14]) != 1 {
		t.Fatalf("LM: %x", m[12:20])
	}
	for _, pos := range []int{20, 28, 36, 44, 52} {
		if n := binary.LittleEndian.Uint16(m[pos : pos+2]); n != 0 {
			t.Fatalf("campo a %d non vuoto: %d", pos, n)
		}
	}
	if f := binary.LittleEndian.Uint32(m[60:64]); f&FlagAnonimo == 0 {
		t.Fatalf("manca il flag anonimo: %08x", f)
	}
}

func TestCercaNelBlobSPNEGO(t *testing.T) {
	ch := Challenge(Info{
		TargetName: "CORP", NomeNetBIOS: "FS01", DominioNetBIOS: "CORP",
		NomeDNS: "FS01.corp.example", DominioDNS: "corp.example", AlberoDNS: "corp.example",
	}, &Versione{Major: 10, Minor: 0, Build: 17763, Revisione: 15})
	blob := SPNEGOResp(ch)
	info, err := Cerca(append([]byte{0xa1, 0x82, 0x01}, blob...))
	if err != nil {
		t.Fatal(err)
	}
	if info.NomeNetBIOS != "FS01" || info.DominioNetBIOS != "CORP" || info.NomeDNS != "fs01.corp.example" ||
		info.DominioDNS != "corp.example" || info.TargetName != "CORP" {
		t.Fatalf("info: %+v", info)
	}
	if info.Versione == nil || info.Versione.String() != "10.0.17763" {
		t.Fatalf("versione: %+v", info.Versione)
	}
	m := info.Mappa()
	if m["os_build"] != 17763 || m["dns_tree"] != "corp.example" {
		t.Fatalf("mappa: %v", m)
	}
}

func TestCercaSenzaVersioneOStroncato(t *testing.T) {
	ch := Challenge(Info{TargetName: "WG", NomeNetBIOS: "NAS"}, nil)
	info, err := Cerca(ch)
	if err != nil || info.Versione != nil || info.NomeNetBIOS != "NAS" {
		t.Fatalf("info %+v err %v", info, err)
	}
	if _, err := Cerca([]byte("niente qui")); err != ErrAssente {
		t.Fatalf("atteso ErrAssente, %v", err)
	}
	// Un NEGOTIATE (tipo 1) non e' un CHALLENGE.
	if _, err := Cerca(Negotiate()); err != ErrAssente {
		t.Fatalf("atteso ErrAssente per il tipo 1, %v", err)
	}
	// Offset del TargetInfo fuori dal messaggio: si ignora, senza panico.
	rotto := append([]byte{}, ch...)
	binary.LittleEndian.PutUint32(rotto[44:48], 0xffff)
	if _, err := Interpreta(rotto); err != nil {
		t.Fatal(err)
	}
	// AV pair che dichiara piu' byte di quanti ce ne sono.
	tronco := append([]byte{}, ch[:len(ch)-4]...)
	tronco = append(tronco, 1, 0, 0xff, 0)
	binary.LittleEndian.PutUint16(tronco[40:42], binary.LittleEndian.Uint16(tronco[40:42]))
	_, _ = Interpreta(tronco)
}

func TestTestoRipulito(t *testing.T) {
	if s := testo(UTF16("FS\x1b[31m01\x00"), true); s != "FS[31m01" {
		t.Fatalf("%q", s)
	}
	if s := testo(UTF16(strings.Repeat("a", 400)), true); len(s) != maxCampo {
		t.Fatalf("lunghezza %d", len(s))
	}
}

func TestDER(t *testing.T) {
	for _, n := range []int{0, 127, 128, 255, 256, 70000} {
		b := DER(0x04, make([]byte, n))
		switch {
		case n < 128 && b[1] != byte(n):
			t.Fatalf("%d: %x", n, b[:3])
		case n >= 128 && n <= 255 && (b[1] != 0x81 || b[2] != byte(n)):
			t.Fatalf("%d: %x", n, b[:3])
		case n > 255 && n <= 0xffff && b[1] != 0x82:
			t.Fatalf("%d: %x", n, b[:3])
		case n > 0xffff && b[1] != 0x83:
			t.Fatalf("%d: %x", n, b[:3])
		}
	}
	init := SPNEGOInit(Negotiate())
	if init[0] != 0x60 || !bytes.Contains(init, oidNTLMSSP) || !bytes.Contains(init, Negotiate()[:12]) {
		t.Fatalf("SPNEGO: %x", init)
	}
}

func TestDaFiletime(t *testing.T) {
	// 2024-01-01T00:00:00Z
	ft := uint64(133485408000000000)
	if got := DaFiletime(ft); !got.Equal(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("%v", got)
	}
	if !DaFiletime(0).IsZero() || !DaFiletime(5).IsZero() {
		t.Fatal("FILETIME nullo")
	}
}

func prodottiFinti() []*eol.Prodotto {
	return []*eol.Prodotto{
		{Slug: "windows", Origine: eol.OrigineSnapshot, Cicli: []eol.Ciclo{
			{Nome: "10-22h2", Etichetta: "10 22H2", FineSupporto: "2025-10-14", FineEstesa: "2028-10-10", Scaduto: true, Ultima: "10.0.19045"},
			{Nome: "10-1809-e-lts", Etichetta: "10 1809 (E) (LTS)", FineSupporto: "2029-01-09", Ultima: "10.0.17763"},
			{Nome: "10-1809-w", Etichetta: "10 1809 (W)", FineSupporto: "2020-11-10", Scaduto: true, Ultima: "10.0.17763"},
			{Nome: "7-sp1", Etichetta: "7 SP1", FineSupporto: "2020-01-14", Scaduto: true, Ultima: "6.1.7601"},
		}},
		{Slug: "windows-server", Origine: eol.OrigineSnapshot, Cicli: []eol.Ciclo{
			{Nome: "2019", Etichetta: "Windows Server 2019 (LTSC)", FineSupporto: "2029-01-09", Ultima: "10.0.17763"},
			{Nome: "2008-r2-sp1", Etichetta: "Windows Server 2008 R2 SP1 (LTSC)", FineSupporto: "2020-01-14", FineEstesa: "2023-01-10", Scaduto: true, Ultima: "6.1.7601"},
		}},
	}
}

func TestValutaWindows(t *testing.T) {
	ora := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	p := prodottiFinti()

	// Windows 7 / 2008 R2: tutte scadute da anni, ESU finito.
	r := ValutaWindows(p, Versione{Major: 6, Minor: 1, Build: 7601}, ora)
	if !r.FuoriSupporto() || len(r.Candidati) != 2 || r.SoloEstesa || r.GiorniOltre < 365 {
		t.Fatalf("7601: %+v", r)
	}
	if !strings.Contains(r.Etichetta, "Windows 7 SP1") || !strings.Contains(r.Etichetta, "Server 2008 R2") {
		t.Fatalf("etichetta: %q", r.Etichetta)
	}
	// Windows 10 22H2: fuori supporto ordinario, ancora in ESU.
	r = ValutaWindows(p, Versione{Major: 10, Build: 19045}, ora)
	if !r.FuoriSupporto() || !r.SoloEstesa {
		t.Fatalf("19045: %+v", r)
	}
	// 17763: Server 2019 e la LTSC sono supportati, quindi nessuna conclusione.
	r = ValutaWindows(p, Versione{Major: 10, Build: 17763}, ora)
	if r.FuoriSupporto() || len(r.Candidati) != 3 {
		t.Fatalf("17763: %+v", r)
	}
	// Samba (build 0) e build sconosciute: nessun candidato.
	for _, v := range []Versione{{Major: 6, Minor: 1}, {Major: 10, Build: 65000}} {
		if r := ValutaWindows(p, v, ora); r.FuoriSupporto() || len(r.Candidati) != 0 {
			t.Fatalf("%v: %+v", v, r)
		}
	}
}

func TestLeggiWindowsEmbedded(t *testing.T) {
	prodotti, _, err := LeggiWindows(t.Context(), false, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(prodotti) != 2 {
		t.Fatalf("%d prodotti", len(prodotti))
	}
	// La tabella embedded conosce Windows 7 SP1.
	r := ValutaWindows(prodotti, Versione{Major: 6, Minor: 1, Build: 7601}, time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC))
	if !r.FuoriSupporto() {
		t.Fatalf("7601 dalla tabella embedded: %+v", r)
	}
}
