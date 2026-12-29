package main

import (
	"fmt"
	"strings"
	"testing"
)

// XML come lo produce nmap 7.x con -sV: due porte aperte con versione, una
// chiusa, un hostname e la sezione runstats.
const xmlConVersioni = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -oX - -sV -- 10.0.0.1" start="1700000000">
<host starttime="1700000000" endtime="1700000012">
<status state="up" reason="user-set"/>
<address addr="10.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="srv.esempio.it" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="443">
  <state state="open" reason="syn-ack"/>
  <service name="http" product="nginx" version="1.24.0" tunnel="ssl" method="probed" conf="10">
    <cpe>cpe:/a:igor_sysoev:nginx:1.24.0</cpe>
  </service>
</port>
<port protocol="tcp" portid="22">
  <state state="open" reason="syn-ack"/>
  <service name="ssh" product="OpenSSH" version="9.2p1 Debian 2+deb12u2" extrainfo="protocol 2.0" method="probed" conf="10">
    <cpe>cpe:/a:openbsd:openssh:9.2p1</cpe>
    <cpe>cpe:/o:linux:linux_kernel</cpe>
  </service>
</port>
<port protocol="tcp" portid="3306">
  <state state="closed" reason="conn-refused"/>
  <service name="mysql" method="table" conf="3"/>
</port>
</ports>
<os><osmatch name="Linux 5.0 - 5.14" accuracy="95"/></os>
</host>
<runstats><finished time="1700000012" elapsed="12.34" summary="Nmap done; 1 IP address (1 host up) scanned"/></runstats>
</nmaprun>`

const xmlHostGiu = `<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sT -oX - -- 10.0.0.9" start="1700000000">
<runstats><finished time="1700000001" elapsed="0.05" summary="Nmap done; 0 IP addresses (0 hosts up) scanned"/></runstats>
</nmaprun>`

func TestInterpretaVersioni(t *testing.T) {
	res, err := Interpreta([]byte(xmlConVersioni))
	if err != nil {
		t.Fatalf("Interpreta: %v", err)
	}
	if res["host"] != "10.0.0.1" {
		t.Errorf("host = %v", res["host"])
	}
	if res["hostname"] != "srv.esempio.it" {
		t.Errorf("hostname = %v", res["hostname"])
	}
	if res["state"] != "up" {
		t.Errorf("state = %v", res["state"])
	}
	// Le chiavi devono coincidere con quelle di port-scan, cosi' i due scanner
	// sono intercambiabili a valle senza rifare il confronto con gli attesi.
	if got := fmt.Sprint(res["open"]); got != "[22 443]" {
		t.Errorf("open = %v, attese ordinate [22 443]", got)
	}
	if res["open_csv"] != "22,443" {
		t.Errorf("open_csv = %v", res["open_csv"])
	}
	if got := fmt.Sprint(res["closed"]); got != "[3306]" {
		t.Errorf("closed = %v", got)
	}
	if res["duration_ms"] != int64(12340) {
		t.Errorf("duration_ms = %v", res["duration_ms"])
	}
	if res["os"] != "Linux 5.0 - 5.14" {
		t.Errorf("os = %v", res["os"])
	}

	servizi := res["services"].([]map[string]any)
	if len(servizi) != 2 {
		t.Fatalf("servizi = %d, attesi 2 (le chiuse non hanno servizio da riportare)", len(servizi))
	}
	ssh := servizi[0]
	if ssh["port"] != 22 || ssh["service"] != "ssh" {
		t.Fatalf("primo servizio = %v", ssh)
	}
	if ssh["product"] != "OpenSSH" || ssh["version"] != "9.2p1 Debian 2+deb12u2" {
		t.Errorf("prodotto/versione = %v / %v", ssh["product"], ssh["version"])
	}
	// banner e' la forma da confrontare con una cella di CSV.
	if ssh["banner"] != "OpenSSH 9.2p1 Debian 2+deb12u2" {
		t.Errorf("banner = %v", ssh["banner"])
	}
	if ssh["extra_info"] != "protocol 2.0" {
		t.Errorf("extra_info = %v", ssh["extra_info"])
	}
	cpe := ssh["cpe"].([]string)
	if len(cpe) != 2 || cpe[0] != "cpe:/a:openbsd:openssh:9.2p1" {
		t.Errorf("cpe = %v", cpe)
	}
	if servizi[1]["tunnel"] != "ssl" {
		t.Errorf("il tunnel ssl distingue https da http: %v", servizi[1])
	}

	if res["services_csv"] != "22:OpenSSH 9.2p1 Debian 2+deb12u2,443:nginx 1.24.0" {
		t.Errorf("services_csv = %v", res["services_csv"])
	}
}

// Un host che non risponde produce un XML valido senza <host>: e' un esito,
// non un errore di interpretazione.
func TestInterpretaHostGiu(t *testing.T) {
	res, err := Interpreta([]byte(xmlHostGiu))
	if err != nil {
		t.Fatalf("Interpreta: %v", err)
	}
	if res["state"] != "down" {
		t.Errorf("state = %v", res["state"])
	}
	if len(res["open"].([]int)) != 0 {
		t.Errorf("open = %v", res["open"])
	}
	if !strings.Contains(fmt.Sprint(res["detail"]), "0 hosts up") {
		t.Errorf("detail = %v", res["detail"])
	}
}

func TestInterpretaXMLRotto(t *testing.T) {
	if _, err := Interpreta([]byte("<nmaprun><host>")); err == nil {
		t.Fatal("un XML troncato deve dare errore")
	}
}

// Senza -sV nmap indovina il servizio dalla tabella delle porte e non riempie
// prodotto e versione: il nodo deve reggerlo senza inventare nulla.
func TestInterpretaSenzaVersioni(t *testing.T) {
	x := `<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="1.2.3.4" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" method="table"/></port></ports>
</host><runstats><finished elapsed="1"/></runstats></nmaprun>`
	res, err := Interpreta([]byte(x))
	if err != nil {
		t.Fatal(err)
	}
	s := res["services"].([]map[string]any)[0]
	if s["product"] != "" || s["version"] != "" {
		t.Errorf("senza -sV non ci sono prodotto e versione: %v", s)
	}
	// Con banner vuoto il riassunto ripiega sul nome del servizio.
	if res["services_csv"] != "80:http" {
		t.Errorf("services_csv = %v", res["services_csv"])
	}
}

func intensita(n int) *int { return &n }

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
