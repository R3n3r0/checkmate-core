package main

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// --- test di esiti, gravità e contratto -------------------------------------

// TestTuttoPassaDaNetguard: con il blocco stretto attivo, una verifica verso
// il loopback viene fermata da netguard (prova che il Dialer è quello di
// netguard).
func TestTuttoPassaDaNetguard(t *testing.T) {
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "1")
	// Un listener loopback qualunque: netguard deve bloccare prima di arrivarci.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, porta, _ := net.SplitHostPort(ln.Addr().String())

	fs := []plugincontract.Finding{{Asset: "127.0.0.1", Port: atoi(porta), Kind: "open-port", Key: "tcp/" + porta, Severity: "low", Title: "porta aperta"}}
	out, err := esegui(t, `{"provider":"offline"}`, fs)
	if err != nil {
		t.Fatal(err)
	}
	ev := evidenza(findingEmessi(t, out)[0])
	if ev["confermato"] != false {
		t.Fatalf("netguard non ha bloccato il loopback: %v", ev)
	}
	pr := ev["prova"].(map[string]any)
	if e, _ := pr["errore"].(string); !strings.Contains(e, "netguard") {
		t.Fatalf("la connessione non è passata da netguard: %v", pr)
	}
}

// TestSoloCVE: con solo_cve sono verificati solo i finding con una CVE.
func TestSoloCVE(t *testing.T) {
	// Porte loopback chiuse: la verifica di raggiungibilità rifiuta subito,
	// senza tentare un IP esterno (che resterebbe appeso fino al timeout).
	pc := portaChiusa(t)
	fs := []plugincontract.Finding{
		{Asset: "127.0.0.1", Kind: "cve", Key: "CVE-2024-6387", Severity: "critical", Title: "regreSSHion", Port: pc},
		{Asset: "127.0.0.1", Kind: "open-port", Key: "tcp/" + strconv.Itoa(pc), Severity: "info", Title: "SSH", Port: pc},
	}
	out, err := esegui(t, `{"provider":"offline","solo_cve":true,"timeout_s":1}`, fs)
	if err != nil {
		t.Fatal(err)
	}
	em := findingEmessi(t, out)
	if len(em) != 1 {
		t.Fatalf("solo_cve doveva lasciare 1 verifica, ne ha %d", len(em))
	}
	if evidenza(em[0])["origine_key"] != "CVE-2024-6387" {
		t.Fatalf("verificato il finding sbagliato: %v", evidenza(em[0]))
	}
}

// TestGravitaSoloSeConfermato: la gravità sale solo con alza_gravita e solo se
// la verifica conferma.
func TestGravitaSoloSeConfermato(t *testing.T) {
	reg := &contatore{}
	target := serverHTTP(t, reg, nil) // senza HSTS = header debole = confermato
	fs := []plugincontract.Finding{{Asset: target.URL, Kind: "http-header", Key: "strict-transport-security", Severity: "medium", Title: "HSTS"}}
	out, err := esegui(t, `{"provider":"offline","alza_gravita":true}`, fs)
	if err != nil {
		t.Fatal(err)
	}
	if findingEmessi(t, out)[0]["severity"] != "high" {
		t.Fatalf("gravità non alzata a high dopo conferma: %v", findingEmessi(t, out)[0]["severity"])
	}

	// Un header presente non conferma: la gravità resta quella d'origine.
	reg2 := &contatore{}
	buono := serverHTTP(t, reg2, map[string]string{"Strict-Transport-Security": "max-age=63072000"})
	fs2 := []plugincontract.Finding{{Asset: buono.URL, Kind: "http-header", Key: "strict-transport-security", Severity: "medium", Title: "HSTS"}}
	out2, err := esegui(t, `{"provider":"offline","alza_gravita":true}`, fs2)
	if err != nil {
		t.Fatal(err)
	}
	em := findingEmessi(t, out2)[0]
	if evidenza(em)["confermato"] != false || em["severity"] != "medium" {
		t.Fatalf("gravità alzata senza conferma: %v", em)
	}
}

func TestSenzaFinding(t *testing.T) {
	if _, err := (pocVerify{}).Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(`{}`)}); err == nil {
		t.Fatal("senza finding in ingresso deve fallire")
	}
}

func TestConfigRifiutate(t *testing.T) {
	for _, c := range []string{
		`{"provider":"gemini"}`,
		`{"provider":"anthropic","base_url":"https://evil.example"}`,
		`{"api_key_env":"sk-ant-123 abc"}`,
		`{"timeout_s":1000}`,
		`{"max_verifiche":5000}`,
		`{"per_x11":[999]}`,
		`{"base_url":"file:///etc/passwd"}`,
	} {
		if _, err := leggiConfig(json.RawMessage(c)); err == nil {
			t.Errorf("config accettata: %s", c)
		}
	}
}

// TestOggettoPocContratto blocca il contratto della porta "poc" con
// ai-report: ogni voce deve portare asset+kind+key (l'impronta con cui
// ai-report aggancia la prova, plugins/aireport/kpi.go provaDaOggetto) e, per
// una verifica eseguita, il booleano "confirmed" che ai-report riconosce
// (esitoProva). Una verifica non eseguita non porta "confirmed".
func TestOggettoPocContratto(t *testing.T) {
	finding := []plugincontract.Finding{
		{Asset: "https://a.example.com", Kind: "http-exposure", Key: "x-frame", Title: "f1"},
		{Asset: "b.example.com", Kind: "open-port", Key: "tcp/6001", Title: "f2"},
	}
	scelte := []Scelta{{Controllo: "header"}, {Controllo: "x11"}}
	esiti := []Esito{
		{Controllo: "header", Eseguito: true, Confermato: true, Esito: esitoConfermato},
		{Controllo: "x11", Eseguito: false, Confermato: false, Esito: esitoNonEseg},
	}
	poc := oggettoPoc(finding, scelte, esiti, providerOffline, "", "", 0)
	voci, ok := poc["verifiche"].([]map[string]any)
	if !ok || len(voci) != 2 {
		t.Fatalf("verifiche inattese: %T %v", poc["verifiche"], poc["verifiche"])
	}
	for i, v := range voci {
		for _, k := range []string{"asset", "kind", "key"} {
			if s, _ := v[k].(string); s == "" {
				t.Errorf("voce %d: manca %q (serve a ai-report per l'impronta)", i, k)
			}
		}
	}
	if c, ok := voci[0]["confirmed"].(bool); !ok || !c {
		t.Errorf("voce eseguita e confermata: confirmed=%v ok=%v, atteso true", voci[0]["confirmed"], ok)
	}
	if _, ok := voci[1]["confirmed"]; ok {
		t.Errorf("voce non eseguita: non deve avere confirmed, c'è %v", voci[1]["confirmed"])
	}
}
