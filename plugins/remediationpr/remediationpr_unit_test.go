package main

import (
	"encoding/json"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
	"strings"
	"testing"
)

// --- test ---

func TestManifest(t *testing.T) {
	m := remediationPR{}.Manifest()
	if m.Name != "remediation-pr" || m.APIVersion != plugincontract.APIVersion {
		t.Fatal(m.Name)
	}
	approvazione := false
	for _, p := range m.Inputs {
		if p.Name == "plan" {
			approvazione = p.RequiresApproval
		}
	}
	if !approvazione {
		t.Fatal("la porta plan deve richiedere l'approvazione")
	}
	for _, p := range m.Outputs {
		if p.Name == plugincontract.FindingsPort {
			t.Fatal("il nodo non emette findings")
		}
	}
}

func TestEsempi(t *testing.T) {
	t.Setenv(EnvHostAmmessi, "")
	examplekit.Verifica(t, remediationPR{}.Manifest(), func(raw json.RawMessage) error {
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, err := leggiConfig(raw)
		return err
	})
}

func TestLeggiConfig(t *testing.T) {
	t.Setenv(EnvHostAmmessi, "")
	base := `"provider":"github","repo":"acme/shop","token_env":"T"`
	for _, c := range []string{
		`{"repo":"acme/shop","token_env":"T"}`,
		`{` + base + `,"mode":"merge"}`,
		`{"provider":"github","repo":"acme","token_env":"T"}`,
		`{"provider":"github","repo":"acme/../x","token_env":"T"}`,
		`{"provider":"github","repo":"acme/shop","token_env":"ghp_x y"}`,
		`{` + base + `,"manifests":["../go.mod"]}`,
		`{` + base + `,"manifests":["Cargo.toml"]}`,
		`{` + base + `,"max_prs":21}`,
		`{` + base + `,"branch_prefix":"../x"}`,
		`{` + base + `,"base_url":"http://api.example.com"}`,
		`{` + base + `,"base_branch":"main..x"}`,
		`{` + base + `,"labels":["a,b"]}`,
		`{` + base + `,"retries":9}`,
		`{` + base + `,"timeout_ms":999999}`,
		`{` + base + `,"sconosciuto":1}`,
	} {
		if _, err := leggiConfig(json.RawMessage(c)); err == nil {
			t.Errorf("config accettata: %s", c)
		}
	}
	imp, err := leggiConfig(json.RawMessage(`{` + base + `}`))
	if err != nil || imp.Modo != modoDryRun || imp.base != "https://api.github.com" || imp.MaxPR != maxPRDefault || imp.soglia != plugincontract.SeverityMedium {
		t.Fatalf("%+v %v", imp, err)
	}
	if _, err := leggiConfig(json.RawMessage(`{"provider":"gitlab","repo":"gruppo/sotto/progetto","token_env":"T"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestBersaglio(t *testing.T) {
	for _, c := range []struct {
		att  string
		fix  map[string][]string
		vuol string
		rest int
	}{
		{"1.9.0", map[string][]string{"A": {"1.9.1"}, "B": {"1.10.0"}}, "1.10.0", 0},
		{"1.4.0", map[string][]string{"A": {"2.0.0"}}, "", 1},
		// Con la major 0 anche la minor e' una rottura.
		{"0.17.0", map[string][]string{"A": {"0.18.0"}}, "", 1},
		{"0.17.0", map[string][]string{"A": {"0.17.2", "0.18.0"}}, "0.17.2", 0},
		// Pre-release scartate.
		{"2.14.1", map[string][]string{"A": {"2.15.0-rc1", "2.15.0"}}, "2.15.0", 0},
		// La correzione piu' bassa per ogni vulnerabilita', poi la piu' alta.
		{"4.17.15", map[string][]string{"A": {"4.17.21", "4.17.19"}, "B": {"5.0.0"}}, "4.17.19", 1},
	} {
		v, _, rest := Bersaglio(c.att, c.fix)
		if v != c.vuol || len(rest) != c.rest {
			t.Errorf("%s %v: %q %v, atteso %q", c.att, c.fix, v, rest, c.vuol)
		}
	}
}

func TestTrovaDipendenza(t *testing.T) {
	for _, c := range []struct {
		eco, file, testo, nome, verso, riga, motivo string
	}{
		{"Go", "go.mod", goModProva, "github.com/gin-gonic/gin", "1.9.1", "\tgithub.com/gin-gonic/gin v1.9.1", ""},
		{"Go", "go.mod", goModProva, "golang.org/x/net", "0.17.1", "\tgolang.org/x/net v0.17.1 // indirect", ""},
		{"npm", "package.json", packageJSONProva, "lodash", "4.17.21", `    "lodash": "^4.17.21",`, ""},
		{"npm", "package.json", packageJSONProva, "left-pad", "1.3.0", "", "non semplice"},
		{"PyPI", "requirements.txt", requirementsProva, "django", "3.2.25", "Django==3.2.25", ""},
		{"PyPI", "requirements.txt", requirementsProva, "Requests", "2.31.0", "requests[socks] == 2.31.0  # http", ""},
		{"Maven", "pom.xml", pomProva, "org.apache.logging.log4j:log4j-core", "2.17.1", "      <version>2.17.1</version>", ""},
		{"Maven", "pom.xml", pomProva, "com.example:lib", "1.0.1", "", "proprieta'"},
	} {
		b := TrovaDipendenza(c.eco, c.file, []byte(c.testo), c.nome)
		if !b.Trovato {
			t.Errorf("%s: non trovato", c.nome)
			continue
		}
		if c.motivo != "" {
			if !strings.Contains(b.Motivo, c.motivo) {
				t.Errorf("%s: motivo %q", c.nome, b.Motivo)
			}
			continue
		}
		mod := ApplicaBump(c.eco, b, c.verso)
		if len(mod) != 1 || mod[0].Dopo != c.riga {
			t.Errorf("%s: %+v", c.nome, mod)
		}
	}
	if b := TrovaDipendenza("npm", "package.json", []byte(packageJSONProva), "assente"); b.Trovato {
		t.Fatal("trovato un pacchetto assente")
	}
	conHash := "django==3.2.0 \\\n    --hash=sha256:abc\n"
	if b := TrovaDipendenza("PyPI", "requirements.txt", []byte(conHash), "django"); !strings.Contains(b.Motivo, "--hash") {
		t.Fatalf("requirements con hash: %+v", b)
	}
}

func TestModelli(t *testing.T) {
	ms, err := CaricaModelli()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"KSV017", "AVD-KSV-0017", "KSV-0017"} {
		if ms[CanonicoCheck(id)] == nil || ms[CanonicoCheck(id)].ID != "k8s-privileged-false" {
			t.Errorf("%s: modello non trovato", id)
		}
	}
	m := ms["KSV-17"]
	mod := m.Applica("k8s/deploy.yaml", []byte(deployProva), 6, 10)
	if len(mod) != 1 || mod[0].Riga != 9 || mod[0].Dopo != "            privileged: false   # da togliere" {
		t.Fatalf("%+v", mod)
	}
	// Fuori dalle righe del finding: niente.
	if mod := m.Applica("k8s/deploy.yaml", []byte(deployProva), 1, 5); len(mod) != 0 {
		t.Fatalf("%+v", mod)
	}
	// File di un altro tipo: niente.
	if mod := m.Applica("main.tf", []byte(deployProva), 1, 20); len(mod) != 0 {
		t.Fatalf("%+v", mod)
	}
	tf := "resource \"aws_s3_bucket_public_access_block\" \"b\" {\n  block_public_acls = false\n}\n"
	if mod := ms["AWS-86"].Applica("s3.tf", []byte(tf), 1, 3); len(mod) != 1 || mod[0].Dopo != "  block_public_acls = true" {
		t.Fatalf("%+v", mod)
	}
}
