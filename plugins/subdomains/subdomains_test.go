package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

const rispostaCrt = `[
 {"id":1,"issuer_name":"C=US, O=Let's Encrypt, CN=R3","common_name":"www.esempio.it","name_value":"esempio.it\nwww.esempio.it","not_before":"2023-01-01T00:00:00","not_after":"2023-04-01T00:00:00"},
 {"id":2,"issuer_name":"C=US, O=Let's Encrypt, CN=R10","common_name":"*.esempio.it","name_value":"*.esempio.it\nAPI.Esempio.it.","not_before":"2024-01-01T00:00:00","not_after":"2024-04-01T00:00:00"},
 {"id":3,"issuer_name":"x","common_name":"www.esempio.it","name_value":"www.esempio.it\nadmin@esempio.it\naltro.com\nevil-esempio.it\n-bad.esempio.it","not_before":"2022-06-01T00:00:00","not_after":"2022-09-01T00:00:00"}
]`

func prepara(t *testing.T, h http.HandlerFunc) *string {
	t.Helper()
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Setenv(EnvURLCrtSh, srv.URL)
	t.Setenv(netguard.EnvBloccaPrivati, "")
	vecchio := risolvi
	risolvi = func(ctx context.Context, nome string) ([]string, error) {
		t.Errorf("risoluzione inattesa di %s", nome)
		return nil, errors.New("no")
	}
	t.Cleanup(func() { risolvi = vecchio })
	return &query
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	t.Helper()
	b, _ := json.Marshal(cfg)
	return subdomains{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati})
}
