package main

import (
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestArgomenti(t *testing.T) {
	imp := impostazioniProva(t, `{"repo_url":"https://github.com/example/shop","sast":true}`)
	bl := strings.Join(ArgomentiBL(imp, "/w/vuota"), " ")
	for _, v := range []string{"--validation", "--config", "--unsafe-auto-load-config", "--verbose"} {
		if strings.Contains(bl, v+" ") || strings.HasSuffix(bl, v) {
			t.Errorf("Betterleaks non deve ricevere %s: %s", v, bl)
		}
	}
	if !strings.Contains(bl, "--ignore-gitleaks-allow") || !strings.Contains(bl, "--gitleaks-ignore-path /w/vuota") || !strings.HasSuffix(bl, "-- .") {
		t.Errorf("argomenti di Betterleaks: %s", bl)
	}
	sa := strings.Join(ArgomentiSAST(imp, []string{"regole-checkmate.yaml"}, "files/h"), " ")
	if !strings.Contains(sa, "--disable-nosem") || !strings.Contains(sa, "--config regole-checkmate.yaml") || !strings.HasSuffix(sa, "-- files/h") || strings.Contains(sa, "auto") {
		t.Errorf("argomenti di opengrep: %s", sa)
	}
	imp = impostazioniProva(t, `{"repo_url":"https://github.com/example/shop","honor_suppressions":true}`)
	if bl := strings.Join(ArgomentiBL(imp, "/w/vuota"), " "); strings.Contains(bl, "--ignore-gitleaks-allow") {
		t.Errorf("con honor_suppressions i commenti valgono: %s", bl)
	}
}

func TestAmbienteStrumenti(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "segreto-ereditato-1234")
	t.Setenv("REPO_TOKEN_X", "altro-segreto-5678")
	t.Setenv("BETTERLEAKS_CONFIG", "/tmp/x.toml")
	imp := impostazioniProva(t, `{"repo_url":"https://github.com/example/shop","token_env":"REPO_TOKEN_X","token_kind":"github"}`)
	env := strings.Join(ambienteStrumenti(t.TempDir(), imp), "\n")
	for _, v := range []string{"segreto-ereditato", "altro-segreto", "BETTERLEAKS_CONFIG"} {
		if strings.Contains(env, v) {
			t.Errorf("l'ambiente degli strumenti contiene %s", v)
		}
	}
	if !strings.Contains(env, "HTTPS_PROXY="+proxyChiuso) {
		t.Errorf("manca il proxy chiuso")
	}
}

func TestRegoleIncluse(t *testing.T) {
	var f struct {
		Rules []map[string]any `yaml:"rules"`
	}
	if err := yaml.Unmarshal(regoleIncluse, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Rules) < 5 {
		t.Fatalf("solo %d regole", len(f.Rules))
	}
	visti := map[string]bool{}
	for _, r := range f.Rules {
		id, _ := r["id"].(string)
		if !strings.HasPrefix(id, "checkmate-") || visti[id] || caratteriRegSA.MatchString(id) {
			t.Errorf("id %q non valido o ripetuto", id)
		}
		visti[id] = true
		if s, _ := r["severity"].(string); s != "INFO" && s != "WARNING" && s != "ERROR" {
			t.Errorf("%s: severity %q", id, s)
		}
		if m, _ := r["message"].(string); len(m) < 20 {
			t.Errorf("%s: message assente", id)
		}
		if l, _ := r["languages"].([]any); len(l) == 0 {
			t.Errorf("%s: languages assente", id)
		}
		meta, _ := r["metadata"].(map[string]any)
		if meta["cwe"] == nil || meta["confidence"] == nil || meta["references"] == nil {
			t.Errorf("%s: metadata incompleti", id)
		}
		n := 0
		for _, k := range []string{"pattern", "patterns", "pattern-either"} {
			if r[k] != nil {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: attesa una sola fra pattern, patterns e pattern-either", id)
		}
	}
}

func TestLeggiConfig(t *testing.T) {
	for _, raw := range []string{
		`{"repo_url":"http://github.com/x/y"}`,
		`{"repo_url":"https://user:pw@github.com/x/y"}`,
		`{"repo_url":"https://github.com/x/y?a=1"}`,
		`{"repo_url":"https://github.com/../y"}`,
		`{"repo_url":"https://github.com/x/y","branch":"main","tag":"v1"}`,
		`{"repo_url":"https://github.com/x/y","branch":"--upload-pack=x"}`,
		`{"repo_url":"https://github.com/x/y","history_depth":5000}`,
		`{"repo_url":"https://github.com/x/y","secrets":false,"packages":false}`,
		`{"repo_url":"https://github.com/x/y","sast_rules_dir":"/opt/rules"}`,
		`{"repo_url":"https://github.com/x/y","sast":true,"sast_rules_dir":"rules"}`,
		`{"repo_url":"https://github.com/x/y","sast":true,"builtin_rules":false}`,
		`{"repo_url":"https://github.com/x/y","token_env":"ghp_valore-incollato"}`,
		`{"repo_url":"https://github.com/x/y","token_env":"T"}`,
		`{"repo_url":"https://github.com/x/y","token_env":"T","token_kind":"basic"}`,
		`{"token_env":"T","token_kind":"github"}`,
		`{"repo_url":"https://github.com/x/y","min_severity":"info"}`,
		`{"repo_url":"https://github.com/x/y","max_download_mb":99999}`,
		`{"repo_url":"https://github.com/x/y","timeout_ms":999999999}`,
		`{"repo_url":"https://github.com/x/y","campo_ignoto":1}`,
	} {
		if _, err := leggiConfig(json.RawMessage(raw)); err == nil {
			t.Errorf("config accettata: %s", raw)
		}
	}
	imp := impostazioniProva(t, `{}`)
	if !imp.segreti || !imp.pacchetti || imp.SAST || imp.Storia != storiaDefault || imp.MaxScaricoMB != scaricoDefault {
		t.Errorf("default: %+v", imp)
	}
}

func TestRisolviRepo(t *testing.T) {
	imp := impostazioniProva(t, `{"source_path":"repo","token_env":"T","token_kind":"github","token_host":"github.com"}`)
	r, err := risolviRepo(imp, map[string]any{"source": map[string]any{"repo": "https://github.com/x/y.git"}})
	if err != nil || r.Asset() != "https://github.com/x/y" {
		t.Fatalf("%v %v", r, err)
	}
	if _, err := risolviRepo(imp, map[string]any{"source": map[string]any{"repo": "https://gitlab.com/x/y"}}); err == nil {
		t.Fatalf("il token non deve andare a un altro host")
	}
}
