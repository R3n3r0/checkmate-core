package main

import (
	"encoding/json"
	"testing"
)

// --- casi SPF e panoramica dominio ---

func TestDominioBuono(t *testing.T) {
	out := esegui(t, dominioBuono(), `{"domain":"esempio.it"}`, nil)
	if fs := perChiave(t, out); len(fs) != 0 {
		t.Fatalf("nessun finding atteso, ottenuti %v", fs)
	}
	res := out.Data["result"].(map[string]any)
	if res["dmarc_policy"] != "reject" || res["spf_all"] != "-all" || res["complete"] != true {
		t.Errorf("risultato = %v", res)
	}
	// mx + include + l'mx dell'include non c'e': 2 lookup.
	if res["spf_lookups"] != 2 {
		t.Errorf("spf_lookups = %v", res["spf_lookups"])
	}
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(out.Render, &r); err != nil || len(r.Rows) < 6 {
		t.Fatalf("render = %s", out.Render)
	}
}

func TestDominioVuoto(t *testing.T) {
	fs := perChiave(t, esegui(t, &finto{}, `{"domain":"esempio.it"}`, nil))
	attese := map[string]string{"mx": "info", "spf": "medium", "dmarc": "medium", "caa": "info"}
	for k, s := range attese {
		if sev(fs, k) != s {
			t.Errorf("%s = %v, attesa %s", k, fs[k], s)
		}
	}
	// Senza MX MTA-STS non si valuta.
	if fs["mta-sts"] != nil {
		t.Errorf("mta-sts senza MX: %v", fs["mta-sts"])
	}
}

func TestSPFQualificatori(t *testing.T) {
	casi := map[string]string{
		"v=spf1 mx -all":                  "",
		"v=spf1 mx ~all":                  "",
		"v=spf1 mx +all":                  "high",
		"v=spf1 mx all":                   "high",
		"v=spf1 mx ?all":                  "medium",
		"v=spf1 mx":                       "medium",
		"v=spf1 redirect=_spf.esempio.it": "",
	}
	for record, atteso := range casi {
		r := dominioBuono()
		r.txt["esempio.it"] = []string{record}
		fs := perChiave(t, esegui(t, r, `{"domain":"esempio.it"}`, nil))
		if got := sev(fs, "spf-all"); got != atteso {
			t.Errorf("%q: spf-all %q, atteso %q", record, got, atteso)
		}
	}
}

func TestSPFMultiplo(t *testing.T) {
	r := dominioBuono()
	r.txt["esempio.it"] = []string{"v=spf1 -all", "V=SPF1 mx -all"}
	fs := perChiave(t, esegui(t, r, `{"domain":"esempio.it"}`, nil))
	if sev(fs, "spf") != "medium" || fs["spf-all"] != nil {
		t.Fatalf("spf = %v / spf-all = %v", fs["spf"], fs["spf-all"])
	}
	// "v=spf10" non e' un record SPF.
	if got := recordConPrefisso([]string{"v=spf10 x", "v=spf1"}, "v=spf1"); len(got) != 1 {
		t.Errorf("recordConPrefisso = %v", got)
	}
}

func TestSPFTroppiLookup(t *testing.T) {
	r := dominioBuono()
	// Catena di include: 1 + 4 + 4 + 4 = 13 lookup.
	r.txt["esempio.it"] = []string{"v=spf1 include:a.esempio.it -all"}
	r.txt["a.esempio.it"] = []string{"v=spf1 a mx ptr include:b.esempio.it -all"}
	r.txt["b.esempio.it"] = []string{"v=spf1 a mx exists:x.esempio.it include:c.esempio.it -all"}
	r.txt["c.esempio.it"] = []string{"v=spf1 a mx a:y.esempio.it mx:z.esempio.it -all"}
	out := esegui(t, r, `{"domain":"esempio.it"}`, nil)
	fs := perChiave(t, out)
	if sev(fs, "spf-lookups") != "medium" {
		t.Fatalf("spf-lookups = %v (lookup %v)", fs["spf-lookups"], out.Data["result"].(map[string]any)["spf_lookups"])
	}
	if ev := fs["spf-lookups"]["evidence"].(map[string]any); ev["approximate"] != true {
		t.Errorf("il conteggio va dichiarato approssimato: %v", ev)
	}
}

// Un include che rimanda a se stesso non deve far girare il conteggio
// all'infinito.
func TestSPFCiclo(t *testing.T) {
	r := dominioBuono()
	r.txt["esempio.it"] = []string{"v=spf1 include:a.esempio.it -all"}
	r.txt["a.esempio.it"] = []string{"v=spf1 include:esempio.it include:a.esempio.it -all"}
	out := esegui(t, r, `{"domain":"esempio.it"}`, nil)
	if n := out.Data["result"].(map[string]any)["spf_lookups"]; n != 3 {
		t.Fatalf("spf_lookups = %v, attesi 3", n)
	}
}
