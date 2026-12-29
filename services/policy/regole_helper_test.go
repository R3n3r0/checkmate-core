package policy

import (
	"fmt"
	"strings"
)

// vecchioAmmessoAlTeam è segreti.AmmessoAlTeam com'era prima di Decidi:
// policy non può importare plugins/segreti, che importa policy.
func vecchioAmmessoAlTeam(lista, nome, team string) error {
	if team == "" {
		return nil
	}
	elencato := false
	for _, voce := range strings.Split(lista, ",") {
		n, t, ok := strings.Cut(strings.TrimSpace(voce), "@")
		if !ok || strings.TrimSpace(n) != nome {
			continue
		}
		elencato = true
		if t = strings.TrimSpace(t); t == "*" || strings.EqualFold(t, team) {
			return nil
		}
	}
	if !elencato {
		return nil
	}
	return fmt.Errorf("la variabile %s non e' concessa al team %q: l'amministratore deve aggiungere %s@%s a %s", nome, team, nome, team, "PLUGIN_SECRET_TEAMS")
}

// vecchioHook è il controllo dell'hook prima di oggi: il primo segreto,
// nell'ordine dato (quello ordinato di NomiNellaConfig), che il team non
// può usare.
func vecchioHook(lista string, nomi []string, team string) error {
	for _, n := range nomi {
		if err := vecchioAmmessoAlTeam(lista, n, team); err != nil {
			return err
		}
	}
	return nil
}

func ambiente(v map[string]string) func(string) string {
	return func(k string) string { return v[k] }
}

var listeDiProva = []string{
	"",
	",,,",
	"NETBOX_A@a, SHODAN@*, CONDIVISO@a,CONDIVISO@b",
	"  NETBOX_A  @  A  ,SENZA_CHIOCCIOLA, SHODAN @ * ",
	"NETBOX_A@a,NETBOX_A@*",
	"NETBOX_A@",
	"@a",
	"A@x@y, B@Web, B@ops ,C@*",
	"NETBOX_A@a,netbox_a@b",
	"DUE PAROLE@a",
	"X@a,,Y@b, ,Z",
}

var segretiDiProva = []string{"NETBOX_A", "netbox_a", "SHODAN", "CONDIVISO", "NON_ELENCATO", "A", "B", "C", "X", "Y", "Z", "", " NETBOX_A", "DUE PAROLE", "SENZA_CHIOCCIOLA"}

var teamDiProva = []string{"", "a", "A", "b", "B", "c", "web", "WEB", "ops", "x@y", "*", " a"}

// regolaDB è una regola come la scrive la console (services/policystore).
func regolaDB(id string, r Regola) Regola {
	r.ID, r.Origine, r.Esito = "db:"+id, OrigineDB, EsitoNega
	if r.Nome == "" {
		r.Nome = "regola " + id
	}
	return r
}
