package main

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/secretmask"
	"go-va-continous-scanner/plugins/webmatch"
)

// ruleset identifica le regole di rilevamento. La versione cambia quando
// cambia una regola: va in evidence, cosi' un cambio di finding si spiega.
//
// Le regole sono scritte sui formati pubblici dei token documentati dai
// provider, con gli ID di gitleaks/Betterleaks dove esistono, cosi' che i
// finding si confrontino con quelli di repo-scan e iac-scan. Non c'e' fetch a
// runtime: le regole sono nel binario.
var ruleset = secretmask.Ruleset{Nome: "checkmate-js", Versione: "2026.11.1"}

// Regola e' una regola di rilevamento.
type Regola struct {
	ID          string
	Descrizione string
	Gravita     plugincontract.Severity
	// Parole: almeno una deve comparire (minuscola) nel testo perche' la
	// regola giri. E' un filtro di velocita', non di precisione.
	Parole []string
	Re     *regexp.Regexp
	// Gruppo e' il gruppo dell'espressione che contiene il segreto (0 = tutto).
	Gruppo int
	// MinEntropia scarta i valori a bassa entropia (changeme, aaaaaaa). E'
	// usata solo come filtro dopo un match, mai come rilevatore.
	MinEntropia float64
	// Rifinisci, se c'e', decide sul valore e puo' cambiare regola: un JWT
	// con ruolo service_role di Supabase e' molto piu' grave di un JWT
	// qualunque.
	Rifinisci func(valore string) (id, descr string, sev plugincontract.Severity, ev map[string]any, ok bool)
}

var cifra, lettera = regexp.MustCompile(`[0-9]`), regexp.MustCompile(`[A-Za-z]`)

// valoreValido applica i filtri comuni dopo un match.
func (r Regola) valoreValido(v string) bool {
	if len(v) < 8 || webmatch.Segnaposto(v) || webmatch.Ripetuto(v) {
		return false
	}
	if r.MinEntropia > 0 && secretmask.Entropia(v) < r.MinEntropia {
		return false
	}
	if r.ID == "generic-api-key" {
		// Un identificatore o un percorso (this.state.password, /api/key) non
		// e' un valore segreto: servono lettere e cifre, e niente punti o
		// barre tipici del codice.
		if !cifra.MatchString(v) || !lettera.MatchString(v) || strings.HasPrefix(v, "/") || strings.Count(v, ".") > 1 {
			return false
		}
	}
	return true
}

// rifinisciJWT legge il payload (senza verificare la firma: e' un'analisi, non
// un uso del token). Un JWT con ruolo service_role (Supabase) aggira le
// regole di accesso del database: e' high. Gli altri restano low: nel
// JavaScript pubblico sono spesso chiavi anonime per design.
func rifinisciJWT(v string) (string, string, plugincontract.Severity, map[string]any, bool) {
	parti := strings.Split(v, ".")
	if len(parti) != 3 {
		return "", "", "", nil, false
	}
	corpo, err := base64.RawURLEncoding.DecodeString(parti[1])
	if err != nil {
		return "", "", "", nil, false
	}
	var claim map[string]any
	if json.Unmarshal(corpo, &claim) != nil || len(claim) == 0 {
		return "", "", "", nil, false
	}
	nomi := make([]string, 0, len(claim))
	for k := range claim {
		if len(nomi) < 20 && len(k) <= 40 {
			nomi = append(nomi, k)
		}
	}
	sort.Strings(nomi)
	ev := map[string]any{"jwt_claims": nomi}
	ruolo, _ := claim["role"].(string)
	if ruolo != "" && len(ruolo) <= 40 {
		ev["jwt_role"] = ruolo
	}
	if _, ok := claim["exp"]; !ok {
		ev["jwt_no_expiry"] = true
	}
	if ruolo == "service_role" {
		return "supabase-service-role-key", "chiave service_role di Supabase", plugincontract.SeverityCritical, ev, true
	}
	return "jwt", "JSON Web Token", plugincontract.SeverityLow, ev, true
}

// Corrispondenza e' un segreto trovato in un testo.
type Corrispondenza struct {
	Regola      string
	Descrizione string
	Gravita     plugincontract.Severity
	Valore      string
	Riga        int
	Extra       map[string]any
}

// maxPerTesto limita le corrispondenze per testo: un bundle con migliaia di
// match e' quasi sempre un falso positivo sistematico.
const maxPerTesto = 200

// Cerca applica le regole a un testo. scelte, se non nil, limita le regole.
func Cerca(testo string, scelte map[string]bool) []Corrispondenza {
	minuscolo := strings.ToLower(testo)
	var out []Corrispondenza
	visti := map[string]bool{}
	for _, r := range regole {
		// La chiave service_role di Supabase nasce dalla regola jwt: la regola
		// gira se e' scelta l'una o l'altra, e l'esito si filtra dopo.
		if scelte != nil && !scelte[r.ID] && !(r.ID == "jwt" && scelte["supabase-service-role-key"]) {
			continue
		}
		if !webmatch.Prefiltro(minuscolo, r.Parole) {
			continue
		}
		for _, idx := range r.Re.FindAllStringSubmatchIndex(testo, maxPerTesto) {
			a, b := idx[2*r.Gruppo], idx[2*r.Gruppo+1]
			if a < 0 {
				continue
			}
			v := secretmask.Normalizza(testo[a:b])
			if !r.valoreValido(v) || visti[r.ID+"\x00"+v] {
				continue
			}
			c := Corrispondenza{Regola: r.ID, Descrizione: r.Descrizione, Gravita: r.Gravita, Valore: v, Riga: 1 + strings.Count(testo[:a], "\n")}
			if r.Rifinisci != nil {
				id, d, sev, ev, ok := r.Rifinisci(v)
				if !ok {
					continue
				}
				c.Regola, c.Descrizione, c.Gravita, c.Extra = id, d, sev, ev
				if scelte != nil && !scelte[id] {
					continue
				}
			}
			visti[r.ID+"\x00"+v] = true
			out = append(out, c)
			if len(out) >= maxPerTesto {
				return out
			}
		}
	}
	return out
}

// IDRegole ritorna gli ID delle regole (anche quelli prodotti da Rifinisci).
func IDRegole() []string {
	out := []string{"supabase-service-role-key"}
	for _, r := range regole {
		out = append(out, r.ID)
	}
	sort.Strings(out)
	return out
}
