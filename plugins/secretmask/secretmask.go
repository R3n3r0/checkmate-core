// Package secretmask e' la libreria comune dei plugin che trovano segreti
// veri (js-secrets, repo-scan, iac-scan, scanner-import per Burp,
// leak-exposure-monitor). Non e' un plugin.
//
// Un segreto trovato non deve mai finire in chiaro in key, title, evidence,
// result, log o messaggi d'errore: da li' arriverebbe nel database, nei
// ticket, nelle notifiche e nei SIEM. La libreria da' ai plugin tre cose:
//
//   - Maschera: una forma leggibile che dice di che segreto si tratta (il
//     prefisso di un token, la lunghezza) senza permettere di usarlo;
//   - Impronta: un hash troncato e con separazione di dominio, uguale in
//     tutti i plugin, per la chiave del finding e per correlare lo stesso
//     segreto trovato nel bundle JS e nel repository;
//   - la versione del ruleset con cui il segreto e' stato trovato, in
//     evidence, perche' un cambio di regole spieghi un cambio di finding.
//
// La chiave di un finding di segreto ha sempre la forma
// <regola>/.../<impronta> (docs/plugin-dev/03-findings.md): Chiave la
// costruisce validando le parti.
//
// Cosa la libreria NON fa: non verifica i segreti (nessuna chiamata alle API
// dei provider: sarebbe un uso delle credenziali) e non decide cosa e' un
// segreto, che e' compito delle regole del plugin.
package secretmask

import (
	"fmt"
	"regexp"
	"strings"
)

// Versione e' la versione delle regole di mascheramento e impronta. Cambia
// solo se cambia Impronta: in quel caso tutte le chiavi dei finding di
// segreto cambiano, e i finding vecchi risultano risolti.
const Versione = "1"

// dominio separa le impronte di checkmate dagli hash SHA-256 "nudi": una
// tabella precalcolata di sha256(password comuni) non serve a invertirle.
const dominio = "checkmate/secretmask/v" + Versione + "\x00"

const (
	// LunghezzaImpronta e' il numero di cifre esadecimali dell'impronta.
	LunghezzaImpronta = 12
	// minVisibile e' la lunghezza sotto la quale non si mostra nessun
	// carattere: per un segreto corto anche il prefisso e' troppo.
	minVisibile = 16
	maxPrefisso = 4
	maxParte    = 120
	maxChiave   = 400
	mascherato  = "****"
)

var (
	regolaOK = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	// prefissiNoti sono i prefissi pubblici dei token (documentati dai
	// provider): mostrarli dice di che credenziale si tratta senza ridurne
	// l'entropia.
	prefissiNoti = []string{
		"github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xapp-",
		"sk_live_", "sk_test_", "rk_live_", "pk_live_", "sk-ant-", "sk-proj-", "sk-", "AKIA", "ASIA", "AIza",
		"SG.", "npm_", "pypi-", "dop_v1_", "shpat_", "hf_",
	}
)

// Ruleset identifica le regole di rilevamento di un plugin.
type Ruleset struct {
	// Nome, per esempio "betterleaks".
	Nome string
	// Versione fissata delle regole vendorizzate.
	Versione string
}

// Valida controlla nome e versione del ruleset.
func (r Ruleset) Valida() error {
	if !regolaOK.MatchString(r.Nome) {
		return fmt.Errorf("nome del ruleset %q non valido", tronca(r.Nome, 40))
	}
	if strings.TrimSpace(r.Versione) == "" || len(r.Versione) > 40 || strings.ContainsAny(r.Versione, " \t\r\n/") {
		return fmt.Errorf("versione del ruleset %q non valida", tronca(r.Versione, 40))
	}
	return nil
}

// String e' la forma "nome@versione".
func (r Ruleset) String() string { return r.Nome + "@" + r.Versione }

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
