package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// eseguiConXML esegue il plugin con un nmap finto che restituisce xml.
func eseguiConXML(t *testing.T, xml string) plugincontract.Output {
	t.Helper()
	originale := eseguiNmap
	eseguiNmap = func(context.Context, []string) ([]byte, []byte, error) { return []byte(xml), nil, nil }
	t.Cleanup(func() { eseguiNmap = originale })
	out, err := nmapscan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"host":"10.0.0.1","detect_versions":true}`),
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func TestFindingPerOgniPortaAperta(t *testing.T) {
	out := eseguiConXML(t, xmlConVersioni)
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok {
		t.Fatalf("manca l'uscita findings: %v", out.Data)
	}
	if len(lista) != 2 {
		t.Fatalf("finding = %d, attesi 2 (la 3306 e' chiusa)", len(lista))
	}

	perChiave := map[string]map[string]any{}
	for _, v := range lista {
		f := v.(map[string]any)
		perChiave[f["key"].(string)] = f
		if f["kind"] != "open-port" || f["severity"] != "info" || f["asset"] != "10.0.0.1" {
			t.Errorf("finding inatteso: %v", f)
		}
	}
	ssh, ok := perChiave["tcp/22"]
	if !ok {
		t.Fatalf("manca tcp/22: %v", perChiave)
	}
	if !strings.Contains(ssh["title"].(string), "OpenSSH 9.2p1") {
		t.Errorf("il titolo deve riportare prodotto e versione: %q", ssh["title"])
	}
	ev := ssh["evidence"].(map[string]any)
	if ev["product"] != "OpenSSH" || ev["service"] != "ssh" || !strings.HasPrefix(ev["version"].(string), "9.2p1") {
		t.Errorf("evidenza = %v", ev)
	}
	if cpe, _ := ev["cpe"].([]any); len(cpe) != 2 {
		t.Errorf("cpe = %v", ev["cpe"])
	}
	if ssh["port"] != 22 || ssh["protocol"] != "tcp" {
		t.Errorf("porta/protocollo = %v/%v", ssh["port"], ssh["protocol"])
	}
	if perChiave["tcp/443"]["evidence"].(map[string]any)["tunnel"] != "ssl" {
		t.Errorf("il tunnel ssl va nell'evidenza: %v", perChiave["tcp/443"])
	}

	// Le uscite di prima restano com'erano.
	for _, porta := range []string{"result", "services", "open_ports"} {
		if _, c := out.Data[porta]; !c {
			t.Errorf("manca l'uscita %s", porta)
		}
	}
}

// Ogni finding deve superare la Normalize dell'host, altrimenti viene scartato.
func TestFindingPorteValidi(t *testing.T) {
	res, err := Interpreta([]byte(xmlConVersioni))
	if err != nil {
		t.Fatal(err)
	}
	fs := FindingPorte("10.0.0.1", res["services"].([]map[string]any))
	for _, f := range fs {
		if !f.Normalize() {
			t.Errorf("finding non valido: %+v", f)
		}
	}
}

// Senza -sV non c'e' prodotto: il titolo ripiega sul nome del servizio.
func TestFindingSenzaVersione(t *testing.T) {
	fs := FindingPorte("10.0.0.1", []map[string]any{{"port": 80, "protocol": "tcp", "service": "http"}})
	if len(fs) != 1 || fs[0].Title != "Porta tcp/80 aperta: http" {
		t.Fatalf("finding = %+v", fs)
	}
	if _, c := fs[0].Evidence["product"]; c {
		t.Errorf("un prodotto vuoto non va nell'evidenza: %v", fs[0].Evidence)
	}
}

// Un host giu' non dice nulla sulle porte: niente uscita findings, cosi' l'host
// non chiude i finding del run precedente.
func TestNessunFindingConHostGiu(t *testing.T) {
	out := eseguiConXML(t, xmlHostGiu)
	if _, c := out.Data[plugincontract.FindingsPort]; c {
		t.Fatalf("con l'host giu' l'uscita findings non deve emettere: %v", out.Data[plugincontract.FindingsPort])
	}
}

func TestManifestDichiaraFindings(t *testing.T) {
	for _, p := range (nmapscan{}).Manifest().Outputs {
		if p.Name == plugincontract.FindingsPort && p.Type == plugincontract.TypeFindings {
			return
		}
	}
	t.Fatal("il manifest non dichiara l'uscita findings")
}

// xmlDueHost è una scansione di una rete con due host attivi e uno giù.
const xmlDueHost = `<?xml version="1.0"?>
<nmaprun>
<host><status state="up" reason="syn-ack"/><address addr="192.0.2.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.2p1"><cpe>cpe:/a:openbsd:openssh:9.2p1</cpe></service></port></ports></host>
<host><status state="up" reason="syn-ack"/><address addr="192.0.2.11" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" product="nginx" version="1.24.0"/></port>
<port protocol="tcp" portid="80"><state state="closed" reason="reset"/><service name="http"/></port></ports></host>
<host><status state="down" reason="no-response"/><address addr="192.0.2.12" addrtype="ipv4"/></host>
<runstats><finished elapsed="3.1" summary="3 IP address (2 hosts up)"/></runstats>
</nmaprun>`

// TestPiuHost: con un bersaglio di rete il plugin riporta tutti gli host,
// ogni riga di services ha il suo host e ogni host attivo ha i suoi finding.
func TestPiuHost(t *testing.T) {
	out := eseguiConXML(t, xmlDueHost)
	res := out.Data["result"].(map[string]any)
	if res["host"] != "192.0.2.10" {
		t.Errorf("result deve restare quello del primo host: %v", res["host"])
	}
	if hs := res["hosts"].([]map[string]any); len(hs) != 3 {
		t.Fatalf("hosts = %d, attesi 3", len(hs))
	}
	servizi := out.Data["services"].([]map[string]any)
	if len(servizi) != 2 || servizi[0]["host"] != "192.0.2.10" || servizi[1]["host"] != "192.0.2.11" {
		t.Fatalf("services: %v", servizi)
	}
	lista := out.Data[plugincontract.FindingsPort].([]any)
	asset := map[string]bool{}
	for _, v := range lista {
		asset[v.(map[string]any)["asset"].(string)] = true
	}
	if len(lista) != 2 || !asset["192.0.2.10"] || !asset["192.0.2.11"] {
		t.Errorf("finding per host: %v", lista)
	}
	if strings.Contains(out.Data["result"].(map[string]any)["services_csv"].(string), "80") {
		t.Error("la porta chiusa non deve comparire")
	}
}
