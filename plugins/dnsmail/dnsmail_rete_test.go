package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

// --- server DNS locale: prova il risolutore vero, senza DNS reale ---

// serverDNS risponde su 127.0.0.1 con le risposte indicate per (nome, tipo).
func serverDNS(t *testing.T, risposte map[string][]dnsmessage.Resource) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, da, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if err := q.Unpack(buf[:n]); err != nil || len(q.Questions) == 0 {
				continue
			}
			domanda := q.Questions[0]
			chiave := fmt.Sprintf("%s/%d", strings.ToLower(domanda.Name.String()), domanda.Type)
			r := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: q.ID, Response: true, Authoritative: true, RecursionAvailable: true},
				Questions: q.Questions,
			}
			if ans, ok := risposte[chiave]; ok {
				r.Answers = ans
			} else {
				r.RCode = dnsmessage.RCodeNameError
			}
			b, err := r.Pack()
			if err != nil {
				t.Errorf("pack: %v", err)
				continue
			}
			_, _ = pc.WriteTo(b, da)
		}
	}()
	return pc.LocalAddr().String()
}

func rr(nome string, tipo dnsmessage.Type, corpo dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(nome), Type: tipo, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   corpo,
	}
}

func TestRisolutoreReteConServerLocale(t *testing.T) {
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "")
	caa := append([]byte{0, 5}, []byte("issueletsencrypt.org")...)
	server := serverDNS(t, map[string][]dnsmessage.Resource{
		"esempio.it./16":        {rr("esempio.it.", dnsmessage.TypeTXT, &dnsmessage.TXTResource{TXT: []string{"v=spf1 -all"}})},
		"_dmarc.esempio.it./16": {rr("_dmarc.esempio.it.", dnsmessage.TypeTXT, &dnsmessage.TXTResource{TXT: []string{"v=DMARC1; p=reject"}})},
		"esempio.it./15":        {rr("esempio.it.", dnsmessage.TypeMX, &dnsmessage.MXResource{Pref: 10, MX: dnsmessage.MustNewName("mx.esempio.it.")})},
		"esempio.it./257":       {rr("esempio.it.", dnsmessage.Type(tipoCAA), &dnsmessage.UnknownResource{Type: dnsmessage.Type(tipoCAA), Data: caa})},
	})

	out, err := dnsmail{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"domain":"esempio.it","resolver":"` + server + `","timeout_ms":5000}`),
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	res := out.Data["result"].(map[string]any)
	if res["complete"] != true || res["dmarc_policy"] != "reject" || res["resolver"] != server {
		t.Fatalf("risultato = %v", res)
	}
	rec, _ := res["caa"].([]RecordCAA)
	if len(rec) != 1 || rec[0].Tag != "issue" || rec[0].Valore != "letsencrypt.org" {
		t.Fatalf("caa = %v", res["caa"])
	}
	fs := perChiave(t, out)
	// Manca solo MTA-STS.
	if len(fs) != 1 || sev(fs, "mta-sts") != "info" {
		t.Fatalf("findings = %v", fs)
	}
}

// Con il blocco stretto un resolver su loopback viene rifiutato gia' in
// validazione, prima di qualunque query.
func TestResolverBloccatoDaNetguard(t *testing.T) {
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "1")
	_, err := dnsmail{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"domain":"esempio.it","resolver":"127.0.0.1:53"}`),
	})
	if err == nil || !strings.Contains(err.Error(), "netguard") {
		t.Fatalf("atteso il blocco di netguard, ottenuto %v", err)
	}
}

func TestDecodificaCAA(t *testing.T) {
	if _, ok := decodificaCAA([]byte{0}); ok {
		t.Error("rdata troppo corto accettato")
	}
	if _, ok := decodificaCAA([]byte{0, 9, 'i'}); ok {
		t.Error("tag oltre la fine accettato")
	}
	c, ok := decodificaCAA(append([]byte{128, 5}, []byte("ISSUE;")...))
	if !ok || c.Flag != 128 || c.Tag != "issue" || c.Valore != ";" {
		t.Fatalf("caa = %+v", c)
	}
	if _, _, err := interpretaCAA([]byte{1, 2, 3}, 1); err == nil {
		t.Error("risposta rotta accettata")
	}
}

// TestEsempiManifest fa passare la config di ogni esempio dalla stessa
// validazione di Execute, dominio compreso.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, dnsmail{}.Manifest(), func(c config) error {
		if _, err := validaConfig(c); err != nil {
			return err
		}
		if strings.TrimSpace(c.Dominio) != "" {
			_, err := NormalizzaDominio(c.Dominio)
			return err
		}
		return nil
	})
}
