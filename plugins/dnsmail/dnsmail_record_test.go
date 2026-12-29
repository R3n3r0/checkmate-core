package main

import (
	"net"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// --- casi DMARC, MX, CAA, errori ---

func TestDMARC(t *testing.T) {
	casi := map[string]string{
		"v=DMARC1; p=none; rua=mailto:x@esempio.it": "medium",
		"v=DMARC1; p=quarantine":                    "",
		"v=DMARC1; p=reject; pct=50":                "low",
		"v=DMARC1; rua=mailto:x@esempio.it":         "medium",
	}
	for record, atteso := range casi {
		r := dominioBuono()
		r.txt["_dmarc.esempio.it"] = []string{record}
		fs := perChiave(t, esegui(t, r, `{"domain":"esempio.it"}`, nil))
		if got := sev(fs, "dmarc"); got != atteso {
			t.Errorf("%q: dmarc %q, atteso %q", record, got, atteso)
		}
	}
}

// Per un sottodominio vale la policy sp del dominio padre.
func TestDMARCEreditato(t *testing.T) {
	r := &finto{txt: map[string][]string{
		"_dmarc.esempio.it": {"v=DMARC1; p=reject; sp=none"},
	}}
	out := esegui(t, r, `{"domain":"posta.esempio.it"}`, nil)
	res := out.Data["result"].(map[string]any)
	if res["dmarc_inherited_from"] != "esempio.it" || res["dmarc_policy"] != "none" {
		t.Fatalf("risultato = %v", res)
	}
}

func TestMXNulloEMTASTS(t *testing.T) {
	r := dominioBuono()
	r.mx["esempio.it"] = []*net.MX{{Host: ".", Pref: 0}}
	delete(r.txt, "_mta-sts.esempio.it")
	fs := perChiave(t, esegui(t, r, `{"domain":"esempio.it"}`, nil))
	if fs["mx"] != nil || fs["mta-sts"] != nil {
		t.Fatalf("MX nullo: niente finding mx ne' mta-sts, ottenuti %v", fs)
	}

	r = dominioBuono()
	delete(r.txt, "_mta-sts.esempio.it")
	fs = perChiave(t, esegui(t, r, `{"domain":"esempio.it"}`, nil))
	if sev(fs, "mta-sts") != "info" {
		t.Fatalf("mta-sts = %v", fs["mta-sts"])
	}
}

func TestCAAEreditato(t *testing.T) {
	r := dominioBuono()
	out := esegui(t, r, `{"domain":"www.esempio.it"}`, nil)
	res := out.Data["result"].(map[string]any)
	if res["caa_inherited_from"] != "esempio.it" {
		t.Fatalf("risultato = %v", res)
	}
}

// Senza un server noto la verifica CAA si salta senza finding e senza rendere
// incompleto il quadro.
func TestCAANonDisponibile(t *testing.T) {
	r := dominioBuono()
	r.senzaCAA = true
	out := esegui(t, r, `{"domain":"esempio.it"}`, nil)
	if fs := perChiave(t, out); fs["caa"] != nil {
		t.Fatalf("caa = %v", fs["caa"])
	}
	if out.Data["result"].(map[string]any)["caa_error"] == nil {
		t.Error("il motivo va riportato nel risultato")
	}
}

// Un errore del DNS (non un NXDOMAIN) rende il quadro incompleto: niente
// findings, errore nel risultato.
func TestErroreDNS(t *testing.T) {
	r := dominioBuono()
	r.errori = map[string]error{"_dmarc.esempio.it": &net.DNSError{Err: "server misbehaving", Name: "_dmarc.esempio.it", IsTemporary: true}}
	out := esegui(t, r, `{"domain":"esempio.it"}`, nil)
	if _, c := out.Data[plugincontract.FindingsPort]; c {
		t.Fatal("con un lookup fallito l'uscita findings non deve emettere")
	}
	res := out.Data["result"].(map[string]any)
	if res["complete"] != false || len(res["errors"].([]string)) != 1 {
		t.Fatalf("risultato = %v", res)
	}
}

func TestDominioDalDato(t *testing.T) {
	out := esegui(t, dominioBuono(), `{"domain_path":"email"}`, map[string]any{
		"domain": map[string]any{"email": "Mario.Rossi@Esempio.IT"},
	})
	if out.Data["result"].(map[string]any)["domain"] != "esempio.it" {
		t.Fatalf("risultato = %v", out.Data["result"])
	}
}
