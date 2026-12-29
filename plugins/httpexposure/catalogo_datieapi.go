package main

import (
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// catalogoDatiEApi raccoglie le esposizioni di backup e dump, file di
// configurazione, specifiche API e superfici di osservabilita'.
var catalogoDatiEApi = []Controllo{
	backup("/backup.zip", "Archivio di backup esposto (/backup.zip)", false, "application/zip", "application/x-zip-compressed", "application/octet-stream"),
	backup("/backup.sql", "Dump SQL esposto (/backup.sql)", true, sqlTipi...),
	backup("/dump.sql", "Dump SQL esposto (/dump.sql)", true, sqlTipi...),
	backup("/database.sql", "Dump SQL esposto (/database.sql)", true, sqlTipi...),
	backup("/db.sql", "Dump SQL esposto (/db.sql)", true, sqlTipi...),
	{
		Percorso: "/wp-config.php.bak", Gravita: plugincontract.SeverityHigh,
		Titolo:    "Copia di wp-config.php esposta (/wp-config.php.bak)",
		Dettaglio: "La copia non viene interpretata da PHP e arriva in chiaro: contiene le credenziali del database e le chiavi di WordPress. Rimuoverla e ruotare credenziali e chiavi.",
		Riconosci: func(r *Risposta) (bool, map[string]any) {
			if r.Status != 200 {
				return false, nil
			}
			trovate := map[string]bool{}
			for _, m := range costantiWP.FindAllStringSubmatch(r.testo(), -1) {
				trovate[m[1]] = true
			}
			if !trovate["DB_NAME"] || (!trovate["DB_USER"] && !trovate["DB_PASSWORD"]) {
				return false, nil
			}
			nomi := make([]string, 0, len(trovate))
			for n := range trovate {
				nomi = append(nomi, n)
			}
			sort.Strings(nomi)
			return true, map[string]any{"constants": nomi}
		},
	},
	{
		Percorso: "/config.json", Gravita: plugincontract.SeverityLow,
		Titolo:    "File config.json esposto",
		Dettaglio: "Un file di configurazione JSON e' pubblico. Se contiene chiavi dai nomi sensibili (password, token, secret...) la gravita' sale a medium: verificarne i valori, che non vengono riportati.",
		Riconosci: riconosciConfigJSON,
		GravitaDa: func(ev map[string]any) plugincontract.Severity {
			if s, _ := ev["sensitive_keys"].([]string); len(s) > 0 {
				return plugincontract.SeverityMedium
			}
			return plugincontract.SeverityLow
		},
	},
	specifica("/swagger.json"),
	specifica("/openapi.json"),
	specifica("/api-docs"),
	{
		Percorso: "/debug/pprof/", Gravita: plugincontract.SeverityMedium,
		Titolo:    "Profiler Go (pprof) esposto",
		Dettaglio: "net/http/pprof espone goroutine, heap e riga di comando del processo e permette profili CPU che lo rallentano. Servire pprof solo su un listener interno.",
		Riconosci: func(r *Risposta) (bool, map[string]any) {
			t := r.testo()
			if r.Status != 200 || !(strings.Contains(t, "Types of profiles available") || strings.Contains(t, "goroutine?debug=1")) {
				return false, nil
			}
			return true, map[string]any{}
		},
	},
	{
		Percorso: "/metrics", Gravita: plugincontract.SeverityLow,
		Titolo:    "Metriche Prometheus pubbliche (/metrics)",
		Dettaglio: "Le metriche rivelano versioni, nomi interni, carico e a volte etichette con dati degli utenti. Limitare /metrics alla rete di monitoraggio.",
		Riconosci: func(r *Risposta) (bool, map[string]any) {
			t := r.testo()
			if r.Status != 200 || html(r) || !tipoMetrica.MatchString(t) || !aiutoMetrica.MatchString(t) {
				return false, nil
			}
			return true, map[string]any{"metric_families": len(tipoMetrica.FindAllStringIndex(t, -1))}
		},
	},
	{
		Percorso: "/.well-known/security.txt", Radice: true,
		Riferimenti: []string{"https://www.rfc-editor.org/rfc/rfc9116"},
		Informa:     informaSecurityTxt,
	},
	{
		Percorso: "/robots.txt", Radice: true,
		Informa: informaRobots,
	},
}

var sqlTipi = []string{"application/sql", "application/x-sql", "text/x-sql", "application/octet-stream", "text/plain"}
