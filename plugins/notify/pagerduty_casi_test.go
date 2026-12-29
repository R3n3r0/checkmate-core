package main

import (
	"strings"
	"testing"
)

func TestPagerDutyConfigNonValida(t *testing.T) {
	t.Setenv("PD_URL", "https://raccolta.example.net/v2/enqueue")
	casi := map[string]struct {
		cfg, env, msg string
	}{
		"senza routing_key_env":             {`{"channel":"pagerduty"}`, "", "routing_key_env"},
		"valore al posto del nome":          {`{"channel":"pagerduty","routing_key_env":"` + chiavePD + `-x"}`, "", "routing_key_env"},
		"variabile vuota":                   {`{"channel":"pagerduty","routing_key_env":"PD_KEY"}`, "", "PD_KEY"},
		"chiave malformata":                 {`{"channel":"pagerduty","routing_key_env":"PD_KEY"}`, "https://x", "routing key PagerDuty valida"},
		"url http":                          {`{"channel":"pagerduty","routing_key_env":"PD_KEY","url":"http://events.example.invalid/v2/enqueue"}`, chiavePD, "http"},
		"url http anche con allow_insecure": {`{"channel":"pagerduty","routing_key_env":"PD_KEY","url":"http://events.pagerduty.com/v2/enqueue","allow_insecure":true}`, chiavePD, "http"},
		"host fuori da pagerduty.com":       {`{"channel":"pagerduty","routing_key_env":"PD_KEY","url":"https://events.example.com/v2/enqueue"}`, chiavePD, "pagerduty.com"},
		"host che imita pagerduty.com":      {`{"channel":"pagerduty","routing_key_env":"PD_KEY","url":"https://events.pagerduty.com.example.com/v2/enqueue"}`, chiavePD, "pagerduty.com"},
		"host che finisce per pagerduty":    {`{"channel":"pagerduty","routing_key_env":"PD_KEY","url":"https://evilpagerduty.com/v2/enqueue"}`, chiavePD, "pagerduty.com"},
		"porta diversa da 443":              {`{"channel":"pagerduty","routing_key_env":"PD_KEY","url":"https://events.pagerduty.com:8443/v2/enqueue"}`, chiavePD, "porta"},
		"credenziali nella url":             {`{"channel":"pagerduty","routing_key_env":"PD_KEY","url":"https://u:p@events.pagerduty.com/v2/enqueue"}`, chiavePD, "credenziali"},
		"url_env fuori dominio":             {`{"channel":"pagerduty","routing_key_env":"PD_KEY","url_env":"PD_URL"}`, chiavePD, "pagerduty.com"},
	}
	for nome, c := range casi {
		t.Run(nome, func(t *testing.T) {
			t.Setenv("PD_KEY", c.env)
			_, err := esegui(t, c.cfg, map[string]any{"findings": findingTipo})
			if err == nil || !strings.Contains(err.Error(), c.msg) {
				t.Fatalf("err = %v, atteso che citi %q", err, c.msg)
			}
			if c.env != "" && strings.Contains(err.Error(), c.env) {
				t.Fatalf("l'errore riporta il segreto: %v", err)
			}
		})
	}
}

func TestPagerDutyNienteSopraSoglia(t *testing.T) {
	t.Setenv("PD_KEY", chiavePD)
	p, url := nuovoPD(t)
	out, err := esegui(t, cfgPD(url, `,"min_severity":"critical"`), map[string]any{"findings": []any{fnd("h", "cve", "CVE-1", "low", "x", 0)}})
	if err != nil || out.Data["sent"] != false || p.chiamate != 0 {
		t.Fatalf("out %v err %v chiamate %d", out.Data, err, p.chiamate)
	}
}

func TestURLPagerDutyAmmesse(t *testing.T) {
	for _, u := range []string{
		"https://events.pagerduty.com/v2/enqueue",
		"https://events.eu.pagerduty.com/v2/enqueue",
		"https://EVENTS.PagerDuty.com:443/v2/enqueue",
	} {
		if _, err := validaURLPD(u); err != nil {
			t.Errorf("%s rifiutata: %v", u, err)
		}
	}
	got, err := urlEventiPD(config{})
	if err != nil || got != urlPagerDuty {
		t.Fatalf("default = %q, %v", got, err)
	}
}

// Il trigger del finding nuovo e il resolve dello stesso finding risolto
// hanno la stessa dedup_key: l'impronta di asset, kind e key. Il resolve non
// ha payload e passa anche sotto la soglia.
func TestPagerDutyResolveStessaDedupKey(t *testing.T) {
	t.Setenv("PD_KEY", chiavePD)
	p, url := nuovoPD(t)
	nuovo := fnd("10.0.0.2", "cve", "CVE-2024-6387", "critical", "OpenSSH vulnerabile", 22)
	nuovo["event"] = "new"
	if _, err := esegui(t, cfgPD(url, `,"min_severity":"high"`), map[string]any{"findings": []any{nuovo}}); err != nil {
		t.Fatal(err)
	}
	// Al run dopo la gravità era scesa a medium prima della correzione.
	risolto := fnd("10.0.0.2", "cve", "CVE-2024-6387", "medium", "OpenSSH vulnerabile", 22)
	risolto["event"] = "resolved"
	risolto["owner"] = "team-web"
	out, err := esegui(t, cfgPD(url, `,"min_severity":"high"`), map[string]any{"findings": []any{risolto}})
	if err != nil {
		t.Fatal(err)
	}
	if out.Data["sent"] != true || !strings.Contains(string(out.Render), "1 resolve") {
		t.Fatalf("uscita = %v %s", out.Data, out.Render)
	}
	if len(p.eventi) != 2 {
		t.Fatalf("eventi = %d", len(p.eventi))
	}
	trig, res := p.eventi[0], p.eventi[1]
	if trig.EventAction != "trigger" || res.EventAction != "resolve" {
		t.Fatalf("azioni %q, %q", trig.EventAction, res.EventAction)
	}
	if trig.DedupKey == "" || trig.DedupKey != res.DedupKey {
		t.Fatalf("dedup_key diverse: %q / %q", trig.DedupKey, res.DedupKey)
	}
	if res.Payload.Summary != "" || res.Payload.Details != nil {
		t.Fatalf("il resolve non deve avere payload: %+v", res.Payload)
	}
}

func TestGravitaPD(t *testing.T) {
	for in, atteso := range map[string]string{"critical": "critical", "high": "error", "medium": "warning", "low": "info", "info": "info", "": "info", "boh": "info"} {
		if g := gravitaPD(in); g != atteso {
			t.Errorf("gravitaPD(%q) = %q, atteso %q", in, g, atteso)
		}
	}
}
