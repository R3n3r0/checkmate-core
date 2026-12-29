package flow

// Ambiti dei run.
//
// L'ambito di un run è l'impronta dei suoi valori (Ambito) e separa finding,
// stato dei nodi e relazioni per bersaglio. Due regole lo rendono stabile:
//
//   - se il workflow segna dei parametri come Target, contano solo quelli:
//     cambiare un'opzione o il default di una soglia non apre un ambito
//     nuovo;
//   - i valori si normalizzano prima dell'impronta: host e schema in
//     minuscolo, senza il punto finale né la porta di default, liste senza
//     doppioni e in ordine. "A.example." e "a.example" sono lo stesso
//     bersaglio. Ai plugin arrivano i valori come sono stati scritti.
//
// Quando la regola cambia (un parametro diventa Target, o cambia questo
// calcolo) RiallineaAmbiti ricalcola gli ambiti dei run salvati e sposta
// finding, stato e relazioni dal vecchio al nuovo: i finding già aperti
// restano quelli, non se ne apre una copia.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"go-va-continous-scanner/dto"
)

// versioneAmbito cambia quando cambia il calcolo di Ambito: i workflow con
// un ScopeRev di un'altra versione si riallineano all'avvio.
const versioneAmbito = "2"

// pareHost riconosce un valore che è un host, un IP, una rete o un host con
// porta: si confronta senza maiuscole. Un testo libero resta com'è.
var pareHost = regexp.MustCompile(`^[A-Za-z0-9*_.:\-\[\]/]+$`)

// Ambito è l'impronta dei valori di un run: vuota senza valori, altrimenti lo
// sha256 del JSON dei valori normalizzati (encoding/json ordina le chiavi).
// Con parametri Target contano solo quelli. I valori vuoti non ci sono già
// più (RisolviParametri li toglie), quindi aggiungere al workflow un
// parametro facoltativo senza default non cambia l'ambito dei run esistenti.
func Ambito(defs []dto.WorkflowParam, valori map[string]any) string {
	conta := map[string]bool{}
	for _, d := range defs {
		if d.Target {
			conta[d.Name] = true
		}
	}
	norm := make(map[string]any, len(valori))
	for k, v := range valori {
		if len(conta) > 0 && !conta[k] {
			continue
		}
		if v = normaleValore(v); !vuoto(v) {
			norm[k] = v
		}
	}
	if len(norm) == 0 {
		return ""
	}
	b, err := json.Marshal(norm)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func normaleValore(v any) any {
	switch t := v.(type) {
	case string:
		return normaleBersaglio(t)
	case []any:
		visti := map[string]bool{}
		out := make([]string, 0, len(t))
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				continue
			}
			if s = normaleBersaglio(s); s != "" && !visti[s] {
				visti[s] = true
				out = append(out, s)
			}
		}
		sort.Strings(out)
		lista := make([]any, len(out))
		for i, s := range out {
			lista[i] = s
		}
		return lista
	}
	return v
}

// normaleBersaglio porta un valore nella forma con cui si confronta: una URL
// con schema e host in minuscolo, senza porta di default e con almeno "/"
// come percorso; un host (o IP, rete, host:porta) in minuscolo e senza il
// punto finale. Percorso e query di una URL restano come sono.
func normaleBersaglio(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return s
		}
		u.Scheme = strings.ToLower(u.Scheme)
		host, porta := strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), u.Port()
		if (u.Scheme == "http" && porta == "80") || (u.Scheme == "https" && porta == "443") {
			porta = ""
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if porta != "" {
			host += ":" + porta
		}
		u.Host = host
		if u.Path == "" && u.RawPath == "" {
			u.Path = "/"
		}
		return u.String()
	}
	if pareHost.MatchString(s) {
		s = strings.ToLower(s)
		if h, p, ok := strings.Cut(s, ":"); ok && !strings.Contains(p, ":") {
			return strings.TrimSuffix(h, ".") + ":" + p
		}
		return strings.TrimSuffix(s, ".")
	}
	return s
}

// revisioneAmbito è lo ScopeRev atteso per dei parametri: la versione del
// calcolo e i parametri Target.
func revisioneAmbito(defs []dto.WorkflowParam) string {
	var target []string
	for _, d := range defs {
		if d.Target {
			target = append(target, d.Name)
		}
	}
	sort.Strings(target)
	h := sha256.Sum256([]byte(versioneAmbito + "|" + strings.Join(target, ",")))
	return hex.EncodeToString(h[:])
}
