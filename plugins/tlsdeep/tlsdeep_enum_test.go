package main

import (
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestEnumerazioneServerGo(t *testing.T) {
	p := nuovaPKI(t, "")
	porta := serverTLS(t, cfgDebole(p), nil)
	out := esegui(t, `{"host":"127.0.0.1","ports":[`+strconv.Itoa(porta)+`],"handshake_timeout_ms":3000}`)
	fs := findingsDi(t, out)
	ps := strconv.Itoa(porta)
	attesi := map[string]string{
		"tls-cipher " + ps + "/tls1.2/TLS_RSA_WITH_3DES_EDE_CBC_SHA": "medium",
		"tls-cipher " + ps + "/tls1.2/TLS_RSA_WITH_AES_128_CBC_SHA":  "low",
		"tls-cipher " + ps + "/tls1.0/TLS_RSA_WITH_3DES_EDE_CBC_SHA": "medium",
		"tls-revocation " + ps + "/no-revocation-info":               "low",
	}
	for k, sev := range attesi {
		f, ok := fs[k]
		if !ok {
			t.Errorf("finding %s mancante (ho %v)", k, chiavi(fs))
			continue
		}
		if f["severity"] != sev || f["asset"] != "127.0.0.1" {
			t.Errorf("%s: %v %v", k, f["severity"], f["asset"])
		}
	}
	if _, ok := fs["tls-cipher "+ps+"/tls1.2/TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]; ok {
		t.Error("una suite robusta e' diventata un finding")
	}
	// Su un servizio TLS generico TLS 1.0 resta a tls-check: niente tls-protocol.
	for k := range fs {
		if strings.HasPrefix(k, "tls-protocol ") {
			t.Errorf("tls-protocol inatteso %s", k)
		}
	}
	res := out.Data["result"].(map[string]any)
	porte := res["ports"].([]*esitoPorta)
	ei := porte[0].Indirizzi[0]
	if v := ei.Versioni["tls1.2"]; v == nil || len(v.Suite) != 3 {
		t.Errorf("tls1.2: %+v", v)
	}
	if v := ei.Versioni["tls1.0"]; v == nil || !v.Accettata || len(v.Suite) != 2 {
		t.Errorf("tls1.0: %+v", v)
	}
	if v := ei.Versioni["ssl3"]; v == nil || v.Accettata {
		t.Errorf("ssl3: %+v", v)
	}
	if v := ei.Versioni["tls1.3"]; v == nil || !v.Accettata || len(v.Suite) < 2 {
		t.Errorf("tls1.3: %+v", v)
	}
	if len(ei.JARM) != 62 || ei.JARM == strings.Repeat("0", 62) {
		t.Errorf("JARM: %q", ei.JARM)
	}
	if ei.Handshake == 0 || ei.Handshake > handshakeDefault {
		t.Errorf("handshake: %d", ei.Handshake)
	}
	if j, ok := out.Data["jarm"].([]any); !ok || len(j) != 1 {
		t.Errorf("uscita jarm: %v", out.Data["jarm"])
	}
	var render map[string]any
	if json.Unmarshal(out.Render, &render) != nil || len(render["rows"].([]any)) == 0 {
		t.Error("render vuoto")
	}
}

func TestTettoHandshakeNessunFinding(t *testing.T) {
	p := nuovaPKI(t, "")
	porta := serverTLS(t, cfgDebole(p), nil)
	out := esegui(t, `{"host":"127.0.0.1","ports":[`+strconv.Itoa(porta)+`],"max_handshakes":20}`)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Error("findings emessi con un'enumerazione parziale")
	}
	res := out.Data["result"].(map[string]any)
	if !strings.Contains(res["incomplete"].(string), "max_handshakes") {
		t.Errorf("motivo: %v", res["incomplete"])
	}
}

func TestIrraggiungibileNessunFinding(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	porta := l.Addr().(*net.TCPAddr).Port
	l.Close()
	out := esegui(t, `{"host":"127.0.0.1","ports":[`+strconv.Itoa(porta)+`]}`)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Error("findings emessi senza connessione")
	}
}
