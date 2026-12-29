package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// registro e' un finto IANA + registro RDAP sullo stesso server.
type registro struct {
	srv       *httptest.Server
	bootstrap atomic.Int32
	domini    map[string]string // nome -> JSON RDAP
	status    int               // se valorizzato, risposta del registro
}

func avvia(t *testing.T, domini map[string]string) *registro {
	t.Helper()
	r := &registro{domini: domini}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.URL.Path == "/dns.json":
			r.bootstrap.Add(1)
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"version":"1.0","services":[
				[["com","net"],["`+r.srv.URL+`/com/v1/"]],
				[["it"],["ftp://ignorato/","`+r.srv.URL+`/it/"]],
				[["co.uk"],["`+r.srv.URL+`/couk/"]]
			]}`)
		case strings.Contains(req.URL.Path, "/domain/"):
			if r.status != 0 {
				w.WriteHeader(r.status)
				return
			}
			nome := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
			body, ok := r.domini[nome]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				io.WriteString(w, `{"errorCode":404}`)
				return
			}
			w.Header().Set("Content-Type", "application/rdap+json")
			io.WriteString(w, body)
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(r.srv.Close)
	t.Setenv(EnvURLBootstrap, r.srv.URL+"/dns.json")
	return r
}

// fissaOra ferma l'orologio al 2026-06-01.
func fissaOra(t *testing.T) time.Time {
	t.Helper()
	ora := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	orig := adesso
	adesso = func() time.Time { return ora }
	t.Cleanup(func() { adesso = orig })
	return ora
}

func rdap(nome, scadenza string, stati []string, firmato *bool) string {
	m := map[string]any{
		"objectClassName": "domain",
		"ldhName":         strings.ToUpper(nome),
		"status":          stati,
		"events": []any{
			map[string]any{"eventAction": "registration", "eventDate": "2001-03-04T10:00:00Z"},
			map[string]any{"eventAction": "last changed", "eventDate": "2025-03-04T10:00:00.123Z"},
		},
		"entities": []any{
			map[string]any{"objectClassName": "entity", "roles": []any{"registrant"}, "handle": "R1"},
			map[string]any{
				"objectClassName": "entity", "roles": []any{"registrar"}, "handle": "292",
				"publicIds":  []any{map[string]any{"type": "IANA Registrar ID", "identifier": "292"}},
				"vcardArray": []any{"vcard", []any{[]any{"version", map[string]any{}, "text", "4.0"}, []any{"fn", map[string]any{}, "text", "MarkMonitor Inc."}}},
			},
		},
		"nameservers": []any{
			map[string]any{"objectClassName": "nameserver", "ldhName": "NS2.ESEMPIO.COM"},
			map[string]any{"objectClassName": "nameserver", "ldhName": "ns1.esempio.com."},
		},
	}
	if scadenza != "" {
		m["events"] = append(m["events"].([]any), map[string]any{"eventAction": "expiration", "eventDate": scadenza})
	}
	if firmato != nil {
		m["secureDNS"] = map[string]any{"delegationSigned": *firmato}
	}
	b, _ := json.Marshal(m)
	return string(b)
}

var vero, falso = true, false

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := prova(cfg, dati)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	b, _ := json.Marshal(out)
	var back plugincontract.Output
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	return back
}

func prova(cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	var raw json.RawMessage
	if cfg != nil {
		raw, _ = json.Marshal(cfg)
	}
	return rdapdomain{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: dati})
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
		if f["kind"] != kindDominio {
			t.Errorf("kind = %v", f["kind"])
		}
		m[f["key"].(string)] = f
	}
	return m
}
