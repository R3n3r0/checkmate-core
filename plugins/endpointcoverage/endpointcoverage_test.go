package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

var oraTest = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

const segretoTest = "s3greto-dell-app-XYZ"

func fissaOra(t *testing.T) {
	t.Helper()
	prima := adesso
	adesso = func() time.Time { return oraTest }
	t.Cleanup(func() { adesso = prima })
}

func quando(giorni int) string { return oraTest.AddDate(0, 0, -giorni).Format(time.RFC3339) }

// fonteFinta e' un tenant finto: endpoint dei token, API di Defender e
// Graph sullo stesso server di prova.
type fonteFinta struct {
	srv         *httptest.Server
	macchine    []map[string]any
	dispositivi []map[string]any
	altroHost   bool
	rifiuta     bool
	limita      atomic.Int32
	richieste   atomic.Int32
}

func nuovaFonte(t *testing.T) *fonteFinta {
	t.Helper()
	f := &fonteFinta{}
	f.srv = httptest.NewServer(http.HandlerFunc(f.servi))
	t.Cleanup(f.srv.Close)
	t.Setenv(envLogin, f.srv.URL)
	t.Setenv(envDefender, f.srv.URL)
	t.Setenv(envGraph, f.srv.URL)
	t.Setenv("ENTRA_SECRET", segretoTest)
	limiteDefender.Azzera()
	return f
}

func (f *fonteFinta) servi(w http.ResponseWriter, r *http.Request) {
	f.richieste.Add(1)
	if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
		r.ParseForm()
		if f.rifiuta || r.PostForm.Get("client_secret") != segretoTest {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided.","error_codes":[7000215]}`)
			return
		}
		fmt.Fprintf(w, `{"access_token":"tok-%s","token_type":"Bearer"}`, r.PostForm.Get("scope")[8:12])
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok-") || r.Method != http.MethodGet {
		w.WriteHeader(401)
		return
	}
	if f.limita.Load() > 0 {
		f.limita.Add(-1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(429)
		return
	}
	switch {
	case r.URL.Path == "/api/machines":
		// Due pagine: la seconda via @odata.nextLink.
		if r.URL.Query().Get("$skip") == "" {
			next := f.srv.URL + "/api/machines?$top=10000&$skip=2"
			if f.altroHost {
				next = "https://attaccante.example/api/machines?$skip=2"
			}
			json.NewEncoder(w).Encode(map[string]any{"value": f.macchine[:2], "@odata.nextLink": next})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"value": f.macchine[2:]})
	case r.URL.Path == "/v1.0/deviceManagement/managedDevices":
		json.NewEncoder(w).Encode(map[string]any{"value": f.dispositivi})
	default:
		w.WriteHeader(404)
	}
}

func macchineTest() []map[string]any {
	return []map[string]any{
		{"id": "m1", "computerDnsName": "ws01.corp.example", "lastSeen": quando(1), "healthStatus": "Active", "onboardingStatus": "Onboarded", "defenderAvStatus": "Updated", "lastIpAddress": "10.0.0.11"},
		{"id": "m2", "computerDnsName": "ws02.corp.example", "lastSeen": quando(30), "healthStatus": "Inactive", "onboardingStatus": "Onboarded"},
		{"id": "m3", "computerDnsName": "ws03", "lastSeen": quando(1), "healthStatus": "Active", "onboardingStatus": "CanBeOnboarded"},
		{"id": "m4", "computerDnsName": "srv01.corp.example", "lastSeen": quando(1), "healthStatus": "Active", "onboardingStatus": "Onboarded", "defenderAvStatus": "Disabled"},
		{"id": "m5", "computerDnsName": "web.dmz.example", "lastSeen": quando(1), "healthStatus": "Active", "onboardingStatus": "Onboarded"},
		{"id": "m6", "computerDnsName": "web.lab.example", "lastSeen": quando(1), "healthStatus": "Active", "onboardingStatus": "Onboarded"},
		{"id": "m7", "computerDnsName": "ws01.corp.example", "lastSeen": quando(90), "healthStatus": "Inactive", "onboardingStatus": "Onboarded"},
	}
}

func scopertiTest() []any {
	return []any{
		// Le righe di smb-audit: IP come host, e il nome.
		map[string]any{"host": "10.0.0.11", "hostname": "WS01.corp.example."},
		map[string]any{"host": "10.0.0.12", "hostname": "ws02.corp.example"},
		map[string]any{"host": "10.0.0.13", "netbios_name": "WS03"},
		map[string]any{"host": "10.0.0.14", "hostname": "srv01.corp.example"},
		map[string]any{"host": "10.0.0.15", "netbios_name": "WEB"},
		map[string]any{"host": "10.0.0.16", "hostname": "nas01.corp.example"},
		"10.0.0.50",
		"printer-3.corp.example",
	}
}

func cfgBase(extra string) json.RawMessage {
	return json.RawMessage(`{"providers":["defender"],"tenant_id":"contoso.onmicrosoft.com","client_id":"00000000-0000-0000-0000-000000000000","client_secret_env":"ENTRA_SECRET"` + extra + `}`)
}

func esegui(t *testing.T, cfg json.RawMessage, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := endpointcoverage{}.Execute(context.Background(), plugincontract.Input{Config: cfg, Data: dati})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), segretoTest) || strings.Contains(string(b), "tok-") {
		t.Fatal("segreto o token nell'uscita")
	}
	return out
}

func chiavi(out plugincontract.Output) map[string]string {
	m := map[string]string{}
	l, _ := out.Data[plugincontract.FindingsPort].([]any)
	for _, x := range l {
		f := x.(map[string]any)
		m[f["asset"].(string)+"|"+f["key"].(string)] = f["severity"].(string)
	}
	return m
}
