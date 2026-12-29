package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
)

func TestExecuteControlloFallito(t *testing.T) {
	repo, _, _ := repoProva(t)
	esecuzioneProva(t, repo,
		func(string) ([]byte, error) { return nil, errors.New("exit status 1") },
		func(string) ([]byte, error) { return nil, nil })
	out, err := repoScan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"repo_url":"https://github.com/example/shop"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Senza il controllo dei segreti i finding aperti non si risolvono.
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatalf("uscita findings emessa con Betterleaks fallito")
	}
	res := out.Data["result"].(map[string]any)
	if res["checks"].(map[string]string)["secrets"] != "failed" {
		t.Errorf("result: %+v", res)
	}
	if _, ok := out.Data["packages"]; !ok {
		t.Errorf("i pacchetti restano")
	}
}

func TestExecuteSenzaOpengrep(t *testing.T) {
	repo, _, _ := repoProva(t)
	esecuzioneProva(t, repo, func(string) ([]byte, error) { return nil, nil }, func(string) ([]byte, error) { return nil, nil })
	cercaComando = func(string) (string, error) { return "", errors.New("non trovato") }
	_, err := repoScan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"repo_url":"https://github.com/example/shop","sast":true}`),
	})
	if err == nil || !strings.Contains(err.Error(), "OPENGREP=1") {
		t.Fatalf("errore atteso: %v", err)
	}
}

func TestHostRifiutato(t *testing.T) {
	repo, _, _ := repoProva(t)
	esecuzioneProva(t, repo, func(string) ([]byte, error) { return nil, nil }, func(string) ([]byte, error) { return nil, nil })
	risolvi = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	}
	_, err := repoScan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"repo_url":"https://metadata.example.com/x/y"}`),
	})
	if err == nil || !strings.Contains(err.Error(), "rifiutato") {
		t.Fatalf("errore atteso: %v", err)
	}
}

func TestTokenMaiNegliErrori(t *testing.T) {
	repo, _, _ := repoProva(t)
	esecuzioneProva(t, repo, func(string) ([]byte, error) { return nil, nil }, func(string) ([]byte, error) { return nil, nil })
	tok := "glpat-segretissimo-0123456789"
	t.Setenv("REPO_TOK", tok)
	clona = func(_ context.Context, o opzioniClone) (*git.Repository, error) {
		if o.Token != tok || o.Utente != "oauth2" {
			t.Errorf("credenziali del clone: %q", o.Utente)
		}
		return nil, fmt.Errorf("autenticazione fallita per https://oauth2:%s@gitlab.example.com", o.Token)
	}
	_, err := repoScan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"repo_url":"https://gitlab.example.com/x/y","token_env":"REPO_TOK","token_kind":"gitlab"}`),
	})
	if err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("il token compare nell'errore: %v", err)
	}
}

func TestEsempi(t *testing.T) {
	examplekit.Verifica(t, repoScan{}.Manifest(), func(raw json.RawMessage) error {
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, err := leggiConfig(raw)
		return err
	})
}
