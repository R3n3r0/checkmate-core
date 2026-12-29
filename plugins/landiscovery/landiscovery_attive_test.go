package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestSondeAttive(t *testing.T) {
	var descrittori atomic.Int32
	desc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		descrittori.Add(1)
		io.WriteString(w, descrittoreIGD)
	}))
	defer desc.Close()
	impostaPorte(t, map[string]int{
		"nbns": udpFinto(t, false, rispostaNBSTAT),
		"mdns": udpFinto(t, false, rispostaMDNS(t)),
		"ssdp": udpFinto(t, true, rispostaSSDP(desc.URL+"/rootDesc.xml")),
		"wsd":  udpFinto(t, true, rispostaWSD),
	})
	out := esegui(t, map[string]any{"targets": []string{"127.0.0.1"}, "timeout_ms": 300, "retries": 0, "rate": 1000}, nil)

	k := chiavi(t, out)
	for _, atteso := range []string{"nbns/enabled", "mdns/unicast-response", "ssdp/exposed", "upnp/igd-exposed", "wsd/exposed"} {
		f, ok := k[atteso]
		if !ok {
			t.Errorf("finding %q mancante (trovati %v)", atteso, k)
			continue
		}
		if f["asset"] != "127.0.0.1" || f["protocol"] != "udp" {
			t.Errorf("%s: asset o protocollo errati: %v", atteso, f)
		}
	}
	if f := k["upnp/igd-exposed"]; f != nil && f["severity"] != "medium" {
		t.Errorf("IGD: gravità %v", f["severity"])
	}
	if f := k["ssdp/exposed"]; f != nil && !strings.Contains(f["title"].(string), "MiniUPnPd 2.1") {
		t.Errorf("titolo SSDP: %v", f["title"])
	}
	if descrittori.Load() != 1 {
		t.Errorf("descrittori scaricati: %d, atteso 1", descrittori.Load())
	}

	dev := out.Data["devices"].([]any)
	if len(dev) != 1 {
		t.Fatalf("devices: %v", dev)
	}
	d := dev[0].(map[string]any)
	if d["netbios_name"] != "WS01" || d["workgroup"] != "CORP" || d["mac"] != "00:11:22:33:44:55" || d["type"] != "router" {
		t.Errorf("dispositivo: %v", d)
	}
	if n, _ := d["mdns_hostnames"].([]string); len(n) == 0 || n[0] != "stampante.local" {
		t.Errorf("hostname mDNS: %v", d["mdns_hostnames"])
	}
	tutto, _ := json.Marshal(out.Data)
	if strings.Contains(strings.ToUpper(string(tutto)), "MARIO") {
		t.Error("il nome di un utente collegato (suffisso 0x03) non deve uscire dal plugin")
	}

	servizi := map[string]bool{}
	for _, s := range out.Data["services"].([]any) {
		r := s.(map[string]any)
		servizi[fmt.Sprintf("%s/%v/%s/%s", r["service"], r["port"], r["product"], r["version"])] = true
	}
	for _, atteso := range []string{"ssdp/1900/MiniUPnPd/2.1", "ipp/631//", "upnp/" + strings.TrimPrefix(desc.URL[strings.LastIndex(desc.URL, ":"):], ":") + "/ACME Gateway 3000/3.2.1", "wsd/8899/DS-2CD2143G0-I/"} {
		if !servizi[atteso] {
			t.Errorf("servizio %q mancante: %v", atteso, servizi)
		}
	}
	if h := out.Data["hosts"].([]any); len(h) != 1 || h[0] != "127.0.0.1" {
		t.Errorf("hosts: %v", h)
	}
}

func TestLocationAltroHostNonScaricata(t *testing.T) {
	impostaPorte(t, map[string]int{"ssdp": udpFinto(t, false, rispostaSSDP("http://192.0.2.1:5000/rootDesc.xml"))})
	out := esegui(t, map[string]any{"targets": []string{"127.0.0.1"}, "probes": []string{"ssdp"}, "timeout_ms": 300, "retries": 0}, nil)
	d := out.Data["devices"].([]any)[0].(map[string]any)
	if _, ok := d["upnp"]; ok || !strings.Contains(fmt.Sprint(d["upnp_error"]), "altro indirizzo") {
		t.Fatalf("una LOCATION verso un altro host non va scaricata: %v", d)
	}
	// L'IGD si riconosce comunque dall'ST della risposta SSDP.
	if _, ok := chiavi(t, out)["upnp/igd-exposed"]; !ok {
		t.Error("IGD non riconosciuto dall'ST")
	}
}

func TestNessunaRispostaSenzaFindings(t *testing.T) {
	impostaPorte(t, map[string]int{"nbns": portaUDPMuta(t), "mdns": portaUDPMuta(t), "ssdp": portaUDPMuta(t), "wsd": portaUDPMuta(t)})
	out := esegui(t, map[string]any{"targets": []string{"127.0.0.1"}, "timeout_ms": 100, "retries": 1}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("findings emessi senza alcuna risposta: lo scanner potrebbe non essere sul segmento")
	}
	res := out.Data["result"].(map[string]any)
	if c := res["probes"].(map[string]any)["nbns"].(map[string]any); c["sent"] != 2 {
		t.Errorf("con un ritentativo si mandano due NBSTAT: %v", c)
	}
}
