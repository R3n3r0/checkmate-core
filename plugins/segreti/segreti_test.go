package segreti

import (
	"slices"
	"strings"
	"testing"
)

func TestLegatoIn(t *testing.T) {
	lista := "REG_PW@registry.example.com, SSH_PW@*.corp.example.com,WINRM_PW@10.0.0.0/8,JIRA@Jira.Example.com.,ANY@*"
	casi := []struct {
		nome, host string
		ok         bool
	}{
		{"REG_PW", "registry.example.com", true},
		{"REG_PW", "registry.example.com:5000", true},
		{"REG_PW", "https://registry.example.com/v2/", true},
		{"REG_PW", "https://user@registry.example.com:443/x", true},
		{"REG_PW", "evil.example.com", false},
		{"REG_PW", "registry.example.com.evil.net", false},
		{"SSH_PW", "web1.corp.example.com", true},
		{"SSH_PW", "corp.example.com", false},
		{"SSH_PW", "xcorp.example.com", false},
		{"WINRM_PW", "10.1.2.3", true},
		{"WINRM_PW", "[::ffff:10.1.2.3]:5986", true},
		{"WINRM_PW", "192.168.1.1", false},
		{"WINRM_PW", "dc1.corp.example.com", false},
		{"JIRA", "jira.example.com", true},
		{"ANY", "dovunque.example", true},
		{"ALTRO", "registry.example.com", false},
		{"REG_PW", "", false},
		{"ALTRO", "https://api.github.com", true},
		{"ALTRO", "gitlab.com", true},
		{"ALTRO", "github.com", true},
		{"ALTRO", "github.com.evil.net", false},
	}
	for _, c := range casi {
		err := LegatoIn(lista, c.nome, c.host)
		if (err == nil) != c.ok {
			t.Errorf("%s@%s: err = %v, atteso ok=%v", c.nome, c.host, err, c.ok)
		}
	}
}

func TestListaVuotaNonAutorizza(t *testing.T) {
	t.Setenv(EnvLegami, "")
	err := Legato("TOKEN", "api.example.com")
	if err == nil || !strings.Contains(err.Error(), "TOKEN@api.example.com") || !strings.Contains(err.Error(), EnvLegami) {
		t.Fatalf("err = %v", err)
	}
}

func TestValoreAlPostoDelNome(t *testing.T) {
	err := LegatoIn("", "ghp_abc123SEGRETO-xyz", "api.example.com")
	if err == nil || strings.Contains(err.Error(), "SEGRETO") {
		t.Fatalf("err = %v", err)
	}
}

func TestAmmessoAlTeam(t *testing.T) {
	lista := "NETBOX_A@a, SHODAN@*, CONDIVISO@a,CONDIVISO@b"
	casi := []struct {
		nome, team string
		ok         bool
	}{
		{"NETBOX_A", "a", true},
		{"NETBOX_A", "b", false},
		{"NETBOX_A", "", true}, // workflow comune
		{"SHODAN", "z", true},
		{"CONDIVISO", "b", true},
		{"CONDIVISO", "c", false},
		{"NON_ELENCATO", "c", true},
	}
	for _, c := range casi {
		if err := AmmessoAlTeam(lista, c.nome, c.team); (err == nil) != c.ok {
			t.Errorf("%s per %q: errore %v, atteso ok=%v", c.nome, c.team, err, c.ok)
		}
	}
}

func TestNomiNellaConfig(t *testing.T) {
	got := NomiNellaConfig([]byte(`{"token_env":"A","sources":[{"password_ENV":"B"},{"x":{"api_key_env":" C "}}],"name_env_like":"no","url":"https://x","vuoto_env":""}`))
	want := []string{"A", "B", "C"}
	if !slices.Equal(got, want) {
		t.Fatalf("NomiNellaConfig = %v, atteso %v", got, want)
	}
}
