package main

import (
	"context"
	"errors"
	"go-va-continous-scanner/plugincontract"
	"strings"
	"testing"
)

// --- raccolta e valutazione ---

func debianFinto() *esecutoreFinto {
	return &esecutoreFinto{risposte: map[string]Esito{
		cmdOSRelease:  ok(osDebian10),
		cmdUname:      ok("Linux web01 4.19.0-27-amd64 x86_64\n"),
		cmdDpkg:       ok(dpkgUscita),
		cmdSS:         ok(ssUscita),
		cmdApt:        ok(aptUscita),
		cmdRiavvioDeb: {Stato: 0},
		cmdSSHD:       ok(sshdUscita),
	}}
}

func TestRaccogliDebian(t *testing.T) {
	fissaOra(t, "2026-11-27")
	o := opzioniTest(t, cfgBase+`,"sudo":true,"eol_source":"embedded"}`)
	ex := debianFinto()
	inv := Raccogli(context.Background(), ex, o)
	valutaEOL(context.Background(), inv, false)
	if inv.Ecosistema != "Debian:10" || len(inv.Pacchetti) != 2 {
		t.Fatalf("inventario %+v", inv)
	}
	completo, motivo := inv.Completo(o)
	if !completo {
		t.Fatalf("incompleto: %s", motivo)
	}
	_, fs := Valuta("web01.example.com", inv, o)
	chiavi := map[string]plugincontract.Finding{}
	for _, f := range fs {
		chiavi[f.Kind+"|"+f.Key] = f
	}
	for _, k := range []string{
		"os-eol|os-eol/debian/10",
		"host-config|security-updates-pending",
		"host-config|reboot-required",
		"host-config|sshd/permit-root-login",
		"host-config|sshd/password-authentication",
	} {
		if _, ok := chiavi[k]; !ok {
			t.Errorf("manca il finding %s (ho %v)", k, chiavi)
		}
	}
	if len(fs) != 5 {
		t.Errorf("finding attesi 5, ho %d", len(fs))
	}
	// Debian 10 e' fuori supporto da oltre un anno ma ha ancora ELTS a
	// pagamento: gravita' media, non alta.
	if f := chiavi["os-eol|os-eol/debian/10"]; f.Severity != plugincontract.SeverityMedium || f.Evidence["extended_only"] != true {
		t.Errorf("Debian 10: gravita' %s, evidence %v", f.Severity, f.Evidence)
	}
	// Il comando sshd -T passa solo con sudo, e nessun comando arriva dalla
	// config.
	for _, c := range ex.eseguiti {
		if !strings.HasPrefix(c, "cat ") && !contiene(comandiNoti(), c) {
			t.Errorf("comando fuori dall'elenco fisso: %q", c)
		}
	}
	pk := inv.uscitaPacchetti("web01.example.com", "source")
	righe := pk["packages"].([]map[string]any)
	if len(righe) != 1 || righe[0]["name"] != "openssl" || righe[0]["ecosystem"] != "Debian:10" || pk["manager"] != "dpkg" {
		t.Fatalf("packages %+v", pk)
	}
}

func comandiNoti() []string {
	return []string{cmdOSRelease, cmdOSReleaseAlt, cmdUname, cmdDpkg, cmdRpm, cmdApk, cmdSS, cmdApt, cmdDnf, cmdYum, cmdZypper, cmdRiavvioDeb, cmdRiavvioRHEL, cmdRiavvioSUSE, cmdSSHD}
}

func TestComandoIncertoNienteFindings(t *testing.T) {
	fissaOra(t, "2026-11-27")
	o := opzioniTest(t, cfgBase+`,"eol_source":"embedded"}`)
	ex := debianFinto()
	ex.errori = map[string]error{cmdApt: errors.New("tempo scaduto")}
	inv := Raccogli(context.Background(), ex, o)
	valutaEOL(context.Background(), inv, false)
	if completo, _ := inv.Completo(o); completo {
		t.Fatal("con apt in errore l'uscita findings non va emessa")
	}
	// Senza sudo il controllo sshd non e' attivo e il comando non parte.
	for _, c := range ex.eseguiti {
		if c == cmdSSHD {
			t.Fatal("sudo -n sshd -T eseguito senza sudo: true")
		}
	}
}

func TestRockyRiavvioEUpdate(t *testing.T) {
	fissaOra(t, "2026-11-27")
	o := opzioniTest(t, cfgBase+`,"eol_source":"embedded","checks":["updates","reboot"]}`)
	ex := &esecutoreFinto{risposte: map[string]Esito{
		cmdOSRelease:   ok(osRocky),
		cmdDnf:         {Uscita: []byte("openssl-libs.x86_64  1:3.0.7-28.el9_4  baseos\n"), Stato: 100},
		cmdRiavvioRHEL: {Stato: 1},
	}}
	inv := Raccogli(context.Background(), ex, o)
	valutaEOL(context.Background(), inv, false)
	if c, m := inv.Completo(o); !c {
		t.Fatal(m)
	}
	_, fs := Valuta("10.0.0.7", inv, o)
	if len(fs) != 2 {
		t.Fatalf("attesi update e reboot, ho %+v", fs)
	}
}

func TestDistribuzioneSconosciuta(t *testing.T) {
	o := opzioniTest(t, cfgBase+`,"eol_source":"embedded"}`)
	ex := &esecutoreFinto{risposte: map[string]Esito{
		cmdOSRelease:        ok("ID=gentoo\nNAME=Gentoo\n"),
		cmdSS:               {Stato: statoNonTrovato},
		"cat /proc/net/tcp": ok("  sl local\n   0: 00000000:0016 00000000:0000 0A 0\n"),
	}}
	inv := Raccogli(context.Background(), ex, o)
	valutaEOL(context.Background(), inv, false)
	if c, m := inv.Completo(o); !c {
		t.Fatalf("una distribuzione non coperta e' un esito stabile: %s", m)
	}
	if inv.FonteAscolto != "/proc/net" || len(inv.porteAscolto()) != 1 {
		t.Fatalf("ripiego /proc/net: %+v", inv.Ascolto)
	}
	if inv.ErrorePacchetti == "" {
		t.Fatal("gestore sconosciuto senza errore")
	}
}
