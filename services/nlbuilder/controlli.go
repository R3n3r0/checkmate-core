package nlbuilder

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/services/policy"
)

// Controlli sulla config proposta che il validatore del flow non fa,
// perché una config che il plugin accetta può comunque essere sbagliata
// per una bozza:
//
//   - bersagli e destinatari solo espliciti: ogni host, IP, rete, dominio,
//     URL o indirizzo email della config deve comparire nella richiesta
//     (a meno che sia un default o un valore ammesso dello schema). Un
//     modello che "completa" con example.com o con un IP plausibile
//     manderebbe scansioni, o report, nel posto sbagliato;
//   - segreti solo come nomi di variabili d'ambiente: un campo che porta
//     una chiave, un token o una password deve essere vuoto, e i campi
//     *_env devono contenere un nome di variabile, non il segreto.

// Le parole che fanno leggere un campo come bersaglio (target, hosts,
// base_url, cidrs...) o come destinatario (to, cc, email...) sono quelle
// di policy, nella lettura larga: basta una parola del nome.

var (
	// paroleSegreto sono le parole del nome di un campo che porta un
	// segreto: il campo, se non finisce in _env, deve restare vuoto.
	paroleSegreto = map[string]bool{
		"apikey": true, "token": true, "password": true, "passwd": true, "secret": true,
		"credential": true, "credentials": true, "bearer": true, "webhook": true, "privatekey": true,
	}
	dominioRe   = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$`)
	emailRe     = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[A-Za-z]{2,63}$`)
	nomeEnvRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	segretoRe   = regexp.MustCompile(`^(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|glpat-[A-Za-z0-9_-]{20})`)
	separatori  = regexp.MustCompile(`[\s,;]+`)
	parolaCampo = regexp.MustCompile(`[a-z0-9]+`)
)

// controllaConfig verifica bersagli e segreti nella config di un nodo.
// schema è lo schema della config del plugin, da cui vengono i valori noti
// e i campi che il plugin dichiara bersaglio con x-target.
func controllaConfig(nd dto.NodeCreateDTO, richiesta string, schema json.RawMessage) []string {
	var cfg any
	if json.Unmarshal(nd.Config, &cfg) != nil {
		return nil
	}
	noti := map[string]bool{}
	for _, v := range stringheSchema(schema) {
		noti[v] = true
	}
	c := controllo{nodo: nd.Key, richiesta: strings.ToLower(richiesta), noti: noti, dichiarati: policy.CampiDichiarati(schema)}
	c.visita("", cfg, false)
	sort.Strings(c.errori)
	return c.errori
}

type controllo struct {
	nodo      string
	richiesta string
	noti      map[string]bool
	// dichiarati sono i campi con x-target nello schema: sono bersagli
	// anche se il nome non lo dice.
	dichiarati map[string]string
	errori     []string
	visti      map[string]bool
}

func (c *controllo) add(format string, a ...any) {
	msg := fmt.Sprintf("nodo %q: ", c.nodo) + fmt.Sprintf(format, a...)
	if c.visti == nil {
		c.visti = map[string]bool{}
	}
	if !c.visti[msg] {
		c.visti[msg] = true
		c.errori = append(c.errori, msg)
	}
}

// visita scende nella config: campo è il nome dell'ultimo campo,
// bersaglio se quel nome (o uno sopra) indica un bersaglio.
func (c *controllo) visita(campo string, v any, bersaglio bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, sub := range x {
			c.campo(k, sub, bersaglio)
		}
	case []any:
		for _, sub := range x {
			c.visita(campo, sub, bersaglio)
		}
	case string:
		c.valore(campo, x, bersaglio)
	}
}

func (c *controllo) campo(k string, v any, bersaglio bool) {
	nome := strings.ToLower(k)
	if strings.HasSuffix(nome, "_env") {
		// Il nome della variabile, non il segreto.
		if s, ok := v.(string); ok && s != "" && !nomeEnvRe.MatchString(s) {
			c.add("%s deve contenere il nome di una variabile d'ambiente (es. API_KEY), non un valore", k)
		}
		return
	}
	parole := parolaCampo.FindAllString(strings.ReplaceAll(strings.ReplaceAll(nome, "api_key", "apikey"), "private_key", "privatekey"), -1)
	segreto := false
	for _, p := range parole {
		if paroleSegreto[p] {
			segreto = true
		}
	}
	_, dichiarato := c.dichiarati[k]
	inBersaglio := bersaglio || dichiarato || policy.CampoForseBersaglio(k) || policy.CampoDestinatario(k)
	if segreto && !vuoto(v) {
		c.add("il campo %s contiene un valore: i segreti si indicano solo con il nome di una variabile d'ambiente in un campo *_env", k)
		return
	}
	c.visita(k, v, inBersaglio)
}

func (c *controllo) valore(campo, s string, bersaglio bool) {
	s = strings.TrimSpace(s)
	if s == "" || c.noti[s] {
		return
	}
	if segretoRe.MatchString(s) {
		c.add("%s sembra contenere un segreto: indica solo il nome di una variabile d'ambiente in un campo *_env", nomeCampo(campo))
		return
	}
	for _, t := range separatori.Split(s, -1) {
		if t == "" || c.noti[t] {
			continue
		}
		h, tipo := bersaglioDi(t, bersaglio)
		if h == "" {
			continue
		}
		if !c.esplicito(strings.ToLower(h)) {
			c.add("%s=%q: %s non compare nella richiesta. Bersagli e destinatari vanno scritti esplicitamente: lascia il campo vuoto e segnalalo in notes", nomeCampo(campo), tronca(t, 80), tipo)
		}
	}
}
