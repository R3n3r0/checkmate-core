package main

import (
	"fmt"
	"net/http"
	"slices"

	"go-va-continous-scanner/plugincontract"
)

// descrizioni spiegano, per categoria, perche' un percorso trovato conta.
var descrizioni = map[string]string{
	"vcs":     "Metadati di un sistema di versione o di un editor: possono permettere di ricostruire il codice sorgente, la sua storia e le credenziali committate.",
	"backup":  "Un backup o un archivio raggiungibile dal web contiene spesso codice, configurazioni e dati, e il server lo consegna senza eseguirlo.",
	"config":  "Un file di configurazione può contenere password, chiavi API e indirizzi interni.",
	"debug":   "Pagine di stato, debug e log rivelano versioni, percorsi interni, variabili d'ambiente e a volte dati degli utenti.",
	"admin":   "Un pannello di amministrazione esposto su Internet è un bersaglio per attacchi alle credenziali e per le vulnerabilità del prodotto.",
	"auth":    "Una pagina di accesso non collegata dal sito: va verificato che sia voluta e protetta da tentativi ripetuti.",
	"api":     "Un endpoint API o la sua documentazione: rivela le operazioni disponibili, e va verificato che richieda l'autenticazione.",
	"upload":  "Una directory di file caricati o esportati: può contenere documenti non destinati al pubblico.",
	"docs":    "Documentazione o file di prodotto: rivelano software e versioni installate.",
	"generic": "Un percorso che il server serve ma che nessuna pagina del sito collega.",
	"public":  "Un file che i siti pubblicano di norma.",
}

var gravi = []string{"vcs", "backup", "config", "debug"}

// Gravita decide la gravita' di un percorso trovato. Il plugin guarda la
// risposta e non il contenuto: per questo un file sensibile che risponde 200
// e' medium, non high (http-exposure ne verifica il contenuto).
func Gravita(categoria, esito string) plugincontract.Severity {
	switch esito {
	case "listing":
		return plugincontract.SeverityMedium
	case "ok":
		switch {
		case slices.Contains(gravi, categoria):
			return plugincontract.SeverityMedium
		case categoria == "admin" || categoria == "auth" || categoria == "api" || categoria == "upload":
			return plugincontract.SeverityLow
		}
	case "server-error":
		if slices.Contains(gravi, categoria) {
			return plugincontract.SeverityLow
		}
	}
	return plugincontract.SeverityInfo
}

func (t Trovato) finding(asset, chiave string) (plugincontract.Finding, bool) {
	var titolo string
	switch t.Esito {
	case "listing":
		titolo = fmt.Sprintf("Elenco dei file visibile su %s", chiave)
	case "protected":
		titolo = fmt.Sprintf("%s esiste ma è protetto (%d)", chiave, t.Status)
	case "redirect":
		titolo = fmt.Sprintf("%s rimanda a un'altra pagina (%d)", chiave, t.Status)
	default:
		titolo = fmt.Sprintf("%s risponde %d", chiave, t.Status)
	}
	dettaglio := descrizioni[t.Categoria]
	switch t.Esito {
	case "listing":
		dettaglio = "Il server elenca i file della directory: chiunque vede e scarica tutto ciò che contiene. Disattivare l'indice automatico (autoindex, Options -Indexes). " + dettaglio
	case "protected":
		dettaglio += " Il server lo nega, ma ne conferma l'esistenza: se non serve va tolto."
	default:
		dettaglio += " content-discovery guarda la risposta, non il contenuto: verificalo, o collega le URL a http-exposure."
	}
	ev := map[string]any{
		"status": t.Status, "length": t.Lunghezza, "category": t.Categoria, "outcome": t.Esito,
		"method": http.MethodGet, "depth": t.Profondita,
	}
	if t.Tipo != "" {
		ev["content_type"] = t.Tipo
	}
	if t.Location != "" {
		ev["location"] = t.Location
	}
	if t.Titolo != "" {
		ev["title"] = t.Titolo
	}
	f := plugincontract.Finding{
		Asset: asset, Kind: kindScoperta, Key: chiave, Severity: Gravita(t.Categoria, t.Esito),
		Title: titolo, Detail: dettaglio, Evidence: ev,
	}
	return f, f.Normalize()
}
