// Package segreti lega i segreti dei plugin agli host a cui possono andare.
//
// Un plugin legge un segreto da una variabile d'ambiente che il workflow
// indica per nome, e lo manda a un host che spesso il workflow sceglie: la
// URL di un'API, un registry, un server SSH. PLUGIN_ENV_ALLOW decide quali
// variabili un plugin vede, ma non dove possono andare: senza un legame, chi
// modifica un workflow potrebbe puntare il plugin su un server suo e
// ricevere qualunque segreto autorizzato.
//
// L'operatore lega ogni segreto ai suoi host in PLUGIN_SECRET_HOSTS: voci
// "NOME@host" separate da virgola. L'host puo' essere
//
//   - un nome o un indirizzo esatto: REGISTRY_PW@registry.example.com;
//   - un dominio con i sottodomini: SSH_PW@*.corp.example.com (non il
//     dominio stesso);
//   - una rete, per gli indirizzi IP scritti come tali: WINRM_PW@10.0.0.0/8
//     (un nome che risolve in quella rete non vale: il DNS lo sceglie chi
//     scrive il workflow);
//   - "*", qualunque host: una scelta esplicita dell'operatore, da evitare.
//
// Gli host pubblici dei servizi (api.github.com, github.com, gitlab.com) sono
// sempre ammessi: sono gli host di default dei plugin che ci parlano, e un
// segreto che arriva li' arriva al servizio, non a chi ha scritto il
// workflow.
//
// La porta non conta. Una lista vuota non autorizza nulla. La variabile la
// passa l'host a ogni plugin (non va in PLUGIN_ENV_ALLOW): contiene solo nomi
// e host, non segreti.
package segreti

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"go-va-continous-scanner/services/policy"
)

// EnvLegami e' la variabile con i legami segreto-host.
const EnvLegami = "PLUGIN_SECRET_HOSTS"

var nomeVariabile = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// NomeValido dice se nome ha la forma di un nome di variabile che un campo
// *_env può indicare: lettere, cifre e _, al massimo 128 caratteri.
func NomeValido(nome string) bool { return nomeVariabile.MatchString(nome) }

// ServiziPubblici sono gli host sempre ammessi.
var ServiziPubblici = []string{"api.github.com", "github.com", "gitlab.com"}

// Legato verifica che la variabile nome possa andare all'host. host puo'
// avere la porta, e anche essere una URL: conta solo il nome dell'host.
func Legato(nome, host string) error {
	return LegatoIn(os.Getenv(EnvLegami), nome, host)
}

// LegatoIn e' Legato con una lista data, per i test e per le variabili di
// legame proprie di un plugin.
func LegatoIn(lista, nome, host string) error {
	nome = strings.TrimSpace(nome)
	h := NormalizzaHost(host)
	if nome == "" || h == "" {
		return fmt.Errorf("segreto o host mancante")
	}
	// Chi incolla il token al posto del nome non deve ritrovarlo
	// nell'errore.
	if !nomeVariabile.MatchString(nome) {
		return fmt.Errorf("serve il nome di una variabile d'ambiente, non il suo valore")
	}
	if slices.Contains(ServiziPubblici, h) {
		return nil
	}
	for _, voce := range strings.Split(lista, ",") {
		n, modello, ok := strings.Cut(strings.TrimSpace(voce), "@")
		if !ok || strings.TrimSpace(n) != nome {
			continue
		}
		if Corrisponde(strings.TrimSpace(modello), h) {
			return nil
		}
	}
	return fmt.Errorf("la variabile %s non e' legata all'host %q: l'operatore deve aggiungere %s@%s a %s", nome, h, nome, h, EnvLegami)
}

// NormalizzaHost riduce host (anche "host:porta", "[::1]:443" o una URL) al
// nome in minuscolo, senza punto finale ne' porta. La regola sta in
// services/policy, comune a tutti i controlli sugli host.
func NormalizzaHost(host string) string {
	return policy.NormalizzaHost(host)
}

// Corrisponde applica un modello (host esatto, *.dominio, rete CIDR o *) a
// un host gia' normalizzato: e' policy.Corrisponde, con le regole dei
// segreti (policy.OpzioniSegreti).
func Corrisponde(modello, host string) bool {
	return policy.Corrisponde(modello, host)
}

// EnvTeam e' la variabile con i legami segreto-team: voci NOME@team
// separate da virgola, NOME@* per tutti i team. Un segreto che compare
// nella lista lo usano solo i workflow dei team elencati (e quelli comuni,
// che scrive un amministratore); uno che non compare lo usano tutti, come
// prima dei team.
const EnvTeam = "PLUGIN_SECRET_TEAMS"

// AmmessoAlTeam verifica che un workflow del team possa usare il segreto
// nome secondo la lista (il valore di PLUGIN_SECRET_TEAMS). team "" e' un
// workflow comune: sempre ammesso.
func AmmessoAlTeam(lista, nome, team string) error {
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
	return fmt.Errorf("la variabile %s non e' concessa al team %q: l'amministratore deve aggiungere %s@%s a %s", nome, team, nome, team, EnvTeam)
}

// NomiNellaConfig sono i nomi di variabile che una config di nodo indica
// nei campi *_env, a qualunque profondita' (anche nelle liste di sorgenti).
// Il suffisso si confronta senza badare alle maiuscole: encoding/json nei
// plugin abbina "password_ENV" al campo password_env.
func NomiNellaConfig(config []byte) []string {
	var v any
	if len(config) == 0 || json.Unmarshal(config, &v) != nil {
		return nil
	}
	var out []string
	var visita func(any)
	visita = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				if s, ok := val.(string); ok && strings.HasSuffix(strings.ToLower(k), "_env") {
					if s = strings.TrimSpace(s); s != "" {
						out = append(out, s)
					}
					continue
				}
				visita(val)
			}
		case []any:
			for _, e := range t {
				visita(e)
			}
		}
	}
	visita(v)
	slices.Sort(out)
	return slices.Compact(out)
}
