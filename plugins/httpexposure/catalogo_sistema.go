package main

import (
	"bytes"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// catalogoSistema raccoglie le esposizioni di sorgenti VCS, file segreti,
// pagine di gestione del server e endpoint Spring Boot Actuator.
var catalogoSistema = []Controllo{
	{
		Percorso: "/.git/HEAD", Gravita: plugincontract.SeverityHigh,
		Titolo:      "Repository git esposto (/.git/HEAD)",
		Dettaglio:   "La directory .git e' servita dal web server: con strumenti come git-dumper si ricostruisce il codice sorgente, la storia e spesso credenziali committate. Negare l'accesso a /.git o non pubblicarla.",
		Riferimenti: []string{"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"},
		Riconosci:   riconosciGitHEAD,
	},
	{
		Percorso: "/.git/config", Gravita: plugincontract.SeverityHigh,
		Titolo:    "Configurazione git esposta (/.git/config)",
		Dettaglio: "Il file di configurazione del repository e' leggibile: rivela i remote (a volte con credenziali nella URL) e conferma che tutta la directory .git e' scaricabile. Negare l'accesso a /.git.",
		Riconosci: func(r *Risposta) (bool, map[string]any) {
			if r.Status != 200 || html(r) {
				return false, nil
			}
			t := r.testo()
			if !strings.Contains(t, "[core]") || !formatoGit.MatchString(t) {
				return false, nil
			}
			// La URL del remote non si riporta: puo' contenere un token.
			return true, map[string]any{"has_remote": remoteGit.MatchString(t)}
		},
	},
	{
		Percorso: "/.env", Gravita: plugincontract.SeverityHigh,
		Titolo:    "File .env esposto",
		Dettaglio: "Il file .env contiene di solito password del database, chiavi API e segreti dell'applicazione. Toglierlo dalla document root e ruotare tutti i segreti che conteneva. L'evidenza riporta solo i nomi delle chiavi, mai i valori.",
		Riconosci: riconosciEnv,
	},
	{
		Percorso: "/.DS_Store", Gravita: plugincontract.SeverityLow,
		Titolo:    "File .DS_Store esposto",
		Dettaglio: "Il file di metadati di macOS elenca i nomi dei file della directory, anche di quelli non linkati. Rimuoverlo dal sito e negare l'accesso ai file nascosti.",
		Riconosci: func(r *Risposta) (bool, map[string]any) {
			if r.Status != 200 || !bytes.HasPrefix(r.Corpo, []byte("\x00\x00\x00\x01Bud1")) {
				return false, nil
			}
			return true, map[string]any{"bytes_read": len(r.Corpo)}
		},
	},
	{
		Percorso: "/server-status", Gravita: plugincontract.SeverityMedium,
		Titolo:    "Pagina di stato del server esposta (/server-status)",
		Dettaglio: "mod_status mostra le richieste in corso con URL, query e indirizzi dei client. Limitare /server-status alla rete di amministrazione.",
		Riconosci: func(r *Risposta) (bool, map[string]any) {
			if r.Status != 200 {
				return false, nil
			}
			t := r.testo()
			switch {
			case strings.Contains(t, "Apache Server Status for") || (strings.Contains(t, "Server uptime") && strings.Contains(t, "Scoreboard")):
				return true, map[string]any{"server": "apache"}
			case strings.Contains(t, "Active connections:") && strings.Contains(t, "server accepts handled requests"):
				return true, map[string]any{"server": "nginx"}
			}
			return false, nil
		},
	},
	{
		Percorso: "/server-info", Gravita: plugincontract.SeverityMedium,
		Titolo:    "Configurazione del server esposta (/server-info)",
		Dettaglio: "mod_info mostra moduli e direttive di configurazione di Apache. Disattivarlo o limitarlo alla rete di amministrazione.",
		Riconosci: func(r *Risposta) (bool, map[string]any) {
			if r.Status != 200 || !strings.Contains(r.testo(), "Apache Server Information") {
				return false, nil
			}
			return true, map[string]any{"server": "apache"}
		},
	},
	{
		Percorso: "/phpinfo.php", Gravita: plugincontract.SeverityMedium,
		Titolo:    "Pagina phpinfo() esposta",
		Dettaglio: "phpinfo() rivela versioni, percorsi, moduli, variabili d'ambiente e a volte segreti. Rimuovere il file dal sito.",
		Riconosci: func(r *Risposta) (bool, map[string]any) {
			t := r.testo()
			if r.Status != 200 || !strings.Contains(t, "phpinfo()") || !strings.Contains(t, "PHP Version") {
				return false, nil
			}
			ev := map[string]any{}
			if m := versionePHP.FindStringSubmatch(t); m != nil {
				ev["php_version"] = m[1]
			}
			return true, ev
		},
	},
	{
		Percorso: "/actuator", Gravita: plugincontract.SeverityLow,
		Titolo:    "Indice degli endpoint Spring Boot Actuator esposto",
		Dettaglio: "L'indice di /actuator elenca gli endpoint di gestione esposti. Esporre via web solo health e info, oppure proteggere la gestione con autenticazione o una porta separata.",
		Riconosci: func(r *Risposta) (bool, map[string]any) {
			m, ok := oggettoJSON(r)
			if !ok {
				return false, nil
			}
			links, ok := m["_links"].(map[string]any)
			if !ok {
				return false, nil
			}
			if _, ok := links["self"]; !ok {
				return false, nil
			}
			return true, map[string]any{"endpoints": chiaviOrdinate(links, 30)}
		},
	},
	{
		Percorso: "/actuator/env", Gravita: plugincontract.SeverityHigh,
		Titolo:    "Spring Boot Actuator /env esposto",
		Dettaglio: "/actuator/env espone le proprieta' e le variabili d'ambiente dell'applicazione: password e chiavi sono mascherate solo in parte e, con alcune versioni, recuperabili. Non esporre env via web.",
		Riconosci: func(r *Risposta) (bool, map[string]any) {
			m, ok := oggettoJSON(r)
			if !ok {
				return false, nil
			}
			fonti, ok := m["propertySources"].([]any)
			if !ok {
				return false, nil
			}
			ev := map[string]any{"property_sources": len(fonti)}
			if p, ok := m["activeProfiles"].([]any); ok {
				ev["active_profiles"] = stringhe(p, 10)
			}
			return true, ev
		},
	},
	{
		Percorso: "/actuator/heapdump", Head: true, Gravita: plugincontract.SeverityHigh,
		Titolo:    "Spring Boot Actuator /heapdump esposto",
		Dettaglio: "Il dump dell'heap della JVM contiene in chiaro tutto cio' che l'applicazione ha in memoria: sessioni, password, chiavi. Verificato con HEAD, senza scaricarlo. Non esporre heapdump via web.",
		Riconosci: binario(false, "application/octet-stream", "application/x-hprof", "application/vnd.spring-boot.actuator.v3+octet-stream"),
	},
	{
		Percorso: "/.svn/entries", Gravita: plugincontract.SeverityHigh,
		Titolo:    "Working copy Subversion esposta (/.svn/entries)",
		Dettaglio: "La directory .svn e' servita dal web server: se ne ricostruiscono i sorgenti. Negare l'accesso a /.svn.",
		Riconosci: riconosciSVN,
	},
}
