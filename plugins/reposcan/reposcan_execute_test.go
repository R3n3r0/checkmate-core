package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/secretmask"
)

// esecuzioneProva prepara clone, DNS e strumenti finti.
func esecuzioneProva(t *testing.T, repo string, bl func(dir string) ([]byte, error), sast func(dir string) ([]byte, error)) {
	t.Helper()
	vClona, vRisolvi, vBL, vSA, vCerca := clona, risolvi, eseguiBL, eseguiSASTCmd, cercaComando
	t.Cleanup(func() { clona, risolvi, eseguiBL, eseguiSASTCmd, cercaComando = vClona, vRisolvi, vBL, vSA, vCerca })
	clona = func(_ context.Context, o opzioniClone) (*git.Repository, error) {
		if o.Profondita < 1 || o.MaxByte <= 0 {
			return nil, fmt.Errorf("opzioni del clone: %+v", o)
		}
		return git.PlainOpen(repo)
	}
	risolvi = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("140.82.112.3")}, nil
	}
	cercaComando = func(n string) (string, error) { return "/usr/local/bin/" + n, nil }
	eseguiBL = func(_ context.Context, dir string, args, env []string) ([]byte, []byte, error) {
		out, err := bl(dir)
		return out, nil, err
	}
	eseguiSASTCmd = func(_ context.Context, dir string, args, env []string) ([]byte, []byte, error) {
		out, err := sast(dir)
		return out, nil, err
	}
}

// findingDi decodifica l'uscita findings come la riceve l'host.
func findingDi(t *testing.T, out plugincontract.Output) []plugincontract.Finding {
	t.Helper()
	v, ok := out.Data[plugincontract.FindingsPort]
	if !ok {
		t.Fatalf("uscita findings assente")
	}
	b, _ := json.Marshal(v)
	var fs []plugincontract.Finding
	if err := json.Unmarshal(b, &fs); err != nil {
		t.Fatal(err)
	}
	return fs
}

func reportBL(file, segreto string) []byte {
	b, _ := json.Marshal([]map[string]any{{
		"RuleID": "github-pat", "Description": "GitHub Personal Access Token", "StartLine": 1, "EndLine": 1,
		"Match": "TOKEN=" + segreto, "Secret": segreto, "File": file,
	}})
	return b
}

func TestExecute(t *testing.T) {
	repo, c1, _ := repoProva(t)
	esecuzioneProva(t, repo,
		func(dir string) ([]byte, error) {
			// Betterleaks gira nella cartella files/ con i file scritti.
			if _, err := os.Stat(filepath.Join(dir, "v", "0", ".env")); err != nil {
				return nil, err
			}
			return reportBL("./v/0/.env", segretoProva), nil
		},
		func(dir string) ([]byte, error) {
			if _, err := os.Stat(filepath.Join(dir, fileRegoleIncl)); err != nil {
				return nil, err
			}
			return []byte(`{"results":[{"check_id":"regole-checkmate.checkmate-python-yaml-unsafe-load","path":"files/h/src/app.py","start":{"line":4},"end":{"line":4},"extra":{"message":"yaml.load senza Loader","severity":"ERROR","metadata":{"cwe":["CWE-502: Deserialization"],"confidence":"HIGH","references":["https://pyyaml.org/wiki/PyYAMLDocumentation","javascript:alert(1)"]}}}],"errors":[]}`), nil
		})
	out, err := repoScan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"repo_url":"https://github.com/example/shop.git","sast":true}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	fs := findingDi(t, out)
	if len(fs) != 2 {
		t.Fatalf("finding: %#v", out.Data[plugincontract.FindingsPort])
	}
	perKind := map[string]plugincontract.Finding{}
	for _, f := range fs {
		perKind[f.Kind] = f
		if f.Asset != "https://github.com/example/shop" {
			t.Errorf("asset %q", f.Asset)
		}
	}
	seg := perKind[kindSegreto]
	if want := "github-pat/.env/" + secretmask.Impronta(segretoProva); seg.Key != want {
		t.Errorf("key %q, attesa %q", seg.Key, want)
	}
	if seg.Severity != plugincontract.SeverityMedium || seg.Evidence["in_head"] != false || seg.Evidence["commit"] != c1 || seg.Evidence["context"] != "TOKEN=ghp_****(40)" {
		t.Errorf("segreto solo nella storia: %+v", seg)
	}
	sa := perKind[kindSAST]
	if !strings.HasPrefix(sa.Key, "checkmate-python-yaml-unsafe-load/src/app.py/") || sa.Severity != plugincontract.SeverityHigh || sa.Evidence["rule_source"] != "builtin" {
		t.Errorf("sast: %+v", sa)
	}
	if len(sa.References) != 1 {
		t.Errorf("riferimenti: %v", sa.References)
	}
	pk, _ := out.Data["packages"].(map[string]any)
	pp, _ := pk["packages"].([]any)
	if len(pp) != 1 || pp[0].(map[string]any)["name"] != "lodash" {
		t.Errorf("pacchetti: %#v", pk)
	}
	// Il segreto non lascia mai il processo.
	b, _ := json.Marshal(out)
	if secretmask.Trapela(string(b), segretoProva) {
		t.Fatalf("il segreto compare nell'output")
	}

	// La stessa riga di codice spostata in basso resta lo stesso finding.
	if improntaRighe(filepath.Join(repo, "src", "app.py"), 4, 4) != strings.TrimPrefix(sa.Key, "checkmate-python-yaml-unsafe-load/src/app.py/") {
		t.Errorf("impronta delle righe diversa dal file")
	}
}

func TestExecuteSegretoInHead(t *testing.T) {
	repo, _, c2 := repoProva(t)
	esecuzioneProva(t, repo,
		func(string) ([]byte, error) {
			// Lo stesso segreto in HEAD e nella storia: un finding solo, di HEAD.
			a := reportBL("v/0/.env", segretoProva)
			b := reportBL("h/.env", segretoProva)
			return []byte(strings.TrimSuffix(string(a), "]") + "," + strings.TrimPrefix(string(b), "[")), nil
		},
		func(string) ([]byte, error) { return nil, errors.New("non chiamato") })
	out, err := repoScan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"repo_url":"https://github.com/example/shop","packages":false}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	fs := findingDi(t, out)
	if len(fs) != 1 || fs[0].Severity != plugincontract.SeverityHigh || fs[0].Evidence["commit"] != c2 || fs[0].Evidence["occurrences"] != float64(2) {
		t.Fatalf("finding: %+v", fs)
	}
	if _, ok := out.Data["packages"]; ok {
		t.Errorf("con packages false l'uscita non c'e'")
	}
}
