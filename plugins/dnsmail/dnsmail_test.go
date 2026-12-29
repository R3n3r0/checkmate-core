package main

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// --- risolutore finto e helper condivisi dai test del package ---

type finto struct {
	txt      map[string][]string
	mx       map[string][]*net.MX
	caa      map[string][]RecordCAA
	errori   map[string]error // per nome, su qualunque tipo
	senzaCAA bool
}

func nonEsiste(nome string) error {
	return &net.DNSError{Err: "no such host", Name: nome, IsNotFound: true}
}

func (f *finto) LookupTXT(_ context.Context, nome string) ([]string, error) {
	if err := f.errori[nome]; err != nil {
		return nil, err
	}
	if v, ok := f.txt[nome]; ok {
		return v, nil
	}
	return nil, nonEsiste(nome)
}

func (f *finto) LookupMX(_ context.Context, nome string) ([]*net.MX, error) {
	if err := f.errori[nome]; err != nil {
		return nil, err
	}
	if v, ok := f.mx[nome]; ok {
		return v, nil
	}
	return nil, nonEsiste(nome)
}

func (f *finto) LookupCAA(_ context.Context, nome string) ([]RecordCAA, error) {
	if f.senzaCAA {
		return nil, errCAANonDisponibile
	}
	if v, ok := f.caa[nome]; ok {
		return v, nil
	}
	return nil, nil
}

// dominioBuono e' configurato a dovere: nessun finding atteso.
func dominioBuono() *finto {
	return &finto{
		txt: map[string][]string{
			"esempio.it":          {"google-site-verification=abc", "v=spf1 mx include:_spf.esempio.it -all"},
			"_spf.esempio.it":     {"v=spf1 ip4:192.0.2.0/24 ~all"},
			"_dmarc.esempio.it":   {"v=DMARC1; p=reject; rua=mailto:dmarc@esempio.it"},
			"_mta-sts.esempio.it": {"v=STSv1; id=20240101"},
		},
		mx:  map[string][]*net.MX{"esempio.it": {{Host: "mx1.esempio.it.", Pref: 10}}},
		caa: map[string][]RecordCAA{"esempio.it": {{Tag: "issue", Valore: "letsencrypt.org"}}},
	}
}

func conRisolutore(t *testing.T, r risolutore) {
	t.Helper()
	originale := nuovoRisolutore
	nuovoRisolutore = func(string, time.Duration) risolutore { return r }
	t.Cleanup(func() { nuovoRisolutore = originale })
}

func esegui(t *testing.T, r risolutore, cfg string, dati map[string]any) plugincontract.Output {
	t.Helper()
	conRisolutore(t, r)
	out, err := dnsmail{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg), Data: dati})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func perChiave(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok {
		t.Fatalf("manca l'uscita findings: %v", out.Data["result"])
	}
	m := map[string]map[string]any{}
	for _, v := range lista {
		f := v.(map[string]any)
		if f["kind"] != "dns-mail" || f["asset"] != "esempio.it" {
			t.Errorf("finding inatteso: %v", f)
		}
		m[f["key"].(string)] = f
	}
	return m
}

func sev(fs map[string]map[string]any, k string) string {
	if f := fs[k]; f != nil {
		return f["severity"].(string)
	}
	return ""
}
