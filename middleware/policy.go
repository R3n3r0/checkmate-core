package middleware

import (
	"net/http"
	"strings"
)

// PluginAdmin riserva all'amministratore le operazioni che portano o tolgono
// codice dal server: upload, installazione da repository, disinstallazione,
// e la concessione di capability Linux a un plugin (PUT
// /api/plugins/:id/capabilities), che allarga ciò che il suo codice può fare.
func PluginAdmin(method, path string) bool {
	switch {
	case method == http.MethodPost && (path == "/api/plugins/install" || path == "/api/plugins/install-repo"):
		return true
	case method == http.MethodDelete && strings.HasPrefix(path, "/api/plugins/"):
		return true
	case method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions &&
		strings.HasPrefix(path, "/api/plugins/") && strings.HasSuffix(path, "/capabilities"):
		return true
	}
	return false
}

// SettingsAdmin riserva all'amministratore le modifiche alle impostazioni
// del server (oggi il modello LLM dell'agente: endpoint e chiave API) e la
// prova della connessione, che usa la chiave salvata. Leggerle (GET) resta
// permesso a ogni ruolo: la risposta non contiene la chiave.
func SettingsAdmin(method, path string) bool {
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return false
	}
	return path == "/api/settings" || strings.HasPrefix(path, "/api/settings/")
}

// OpsAdmin riserva all'amministratore le operazioni di gestione sotto
// /api/admin/, con qualunque metodo: oggi il backup del database
// (GET /api/admin/backup), che contiene tutto, finding e segreti cifrati
// compresi.
func OpsAdmin(_, path string) bool {
	return path == "/api/admin" || strings.HasPrefix(path, "/api/admin/")
}

// FuoriDaiTeam sono le richieste che non si possono limitare ai team di una
// persona (services/accesso), e quindi non sono concesse a chi lavora per
// team: l'esecuzione di un plugin fuori da un workflow (non ha un team, e
// può puntare qualunque bersaglio), l'inventario di prima degli asset
// (host, servizi, porte), l'audit log e le metriche, che contano le
// risorse di tutti.
func FuoriDaiTeam(_, path string) bool {
	if path == "/api/plugins/execute" || path == "/api/audit" || path == "/api/metrics" {
		return true
	}
	for _, p := range []string{"/api/hosts", "/api/services", "/api/port-enables"} {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// PublicAPI sono le richieste che si autenticano da sé: la lettura e la
// decisione di un link firmato di approvazione (services/approvals), che
// porta nel body un token HMAC monouso e con scadenza. Chi riceve il link per
// email non ha per forza un accesso alla console.
func PublicAPI(method, path string) bool {
	return method == http.MethodPost && (path == "/api/approval-links/inspect" || path == "/api/approval-links/decide")
}

// AdminOnly è l'insieme delle richieste riservate all'amministratore:
// plugin (PluginAdmin), impostazioni (SettingsAdmin) e gestione (OpsAdmin).
func AdminOnly(method, path string) bool {
	return PluginAdmin(method, path) || SettingsAdmin(method, path) || OpsAdmin(method, path)
}
