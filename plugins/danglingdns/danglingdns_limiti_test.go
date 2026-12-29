package main

import (
	"go-va-continous-scanner/plugincontract"
	"testing"

	"github.com/miekg/dns"
)

func TestErroriNienteFinding(t *testing.T) {
	a := installa(t, nil)
	a.dns.r("example.com", "MX", 0, "example.com MX 10 mail.dead.com.")
	a.dns.r("dead.com", "NS", dns.RcodeNameError)
	a.dns.errori[resolverTest+" b.example.com MX"] = errTimeoutDNS
	out := esegui(t, map[string]any{"checks": []string{"mx"}}, map[string]any{"hosts": []any{"example.com", "b.example.com"}})
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con un nome senza risposta l'uscita findings non deve esserci")
	}
	res := out.Data["result"].(map[string]any)
	if res["error"] == nil || len(res["errors"].([]any)) != 1 {
		t.Errorf("result = %v", res)
	}

	// Registro RDAP in errore: non si sa se il dominio e' libero.
	delete(a.dns.errori, resolverTest+" b.example.com MX")
	a.rdap.guasto = true
	out = esegui(t, map[string]any{"checks": []string{"mx"}}, map[string]any{"hosts": []any{"example.com"}})
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con RDAP in errore l'uscita findings non deve esserci")
	}
}

func TestMaxHostsENomiDalDato(t *testing.T) {
	installa(t, nil)
	righe := []any{
		map[string]any{"name": "a.example.com", "addresses": []any{"192.0.2.1"}},
		map[string]any{"asset": "example.com", "kind": "subdomain", "key": "b.example.com", "title": "x"},
		"https://c.example.com/login",
		"10.0.0.1",
	}
	out := esegui(t, map[string]any{"checks": []string{"mx"}}, map[string]any{"hosts": righe})
	if n := out.Data["result"].(map[string]any)["checked"]; n != float64(3) {
		t.Errorf("nomi controllati = %v", n)
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; !ok {
		t.Fatal("findings attesa")
	}
	out = esegui(t, map[string]any{"checks": []string{"mx"}, "max_hosts": 2}, map[string]any{"hosts": righe})
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("oltre max_hosts l'uscita findings non deve esserci")
	}
}
