// ssh-host-inventory fa l'inventario autenticato di un host Linux via SSH, con
// un account in sola lettura fornito dall'operatore: release del sistema
// (os-release), pacchetti installati (dpkg, rpm, apk), socket in ascolto,
// aggiornamenti di sicurezza in attesa, riavvio richiesto e, solo con sudo -n
// attivato esplicitamente, la configurazione effettiva di sshd (sshd -T).
//
// I comandi sono costanti nel binario: la config sceglie QUALI controlli fare,
// mai COSA eseguire. Un campo "comando" farebbe di chiunque possa modificare
// un workflow un utente con una shell sugli host dell'inventario. Ogni comando
// e' di sola interrogazione (cat, dpkg-query, rpm -q, ss, apt-get -s,
// dnf -C check-update, test -e) e gira in una sessione SSH propria, con un
// tetto all'uscita e un timeout.
//
// La chiave dell'host e' obbligatoria, da known_hosts o da impronte SHA256:
// niente TOFU. Accettare la prima chiave vista vorrebbe dire mandare la
// password a chiunque si metta in mezzo alla prima connessione.
//
// I segreti (password, chiave privata, passphrase) arrivano da variabili
// d'ambiente il cui NOME e' in config: non compaiono mai in risultati,
// finding o errori.
//
// Finding: host-config (reboot-required, security-updates-pending, sshd/*) e
// os-eol (release fuori supporto da endoflife.date). L'uscita findings c'e'
// solo se ogni controllo attivo ha avuto un esito certo.
package main

import (
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type sshhostinventory struct{}

func (sshhostinventory) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "ssh-host-inventory",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryInventory,
		Description: "Inventario autenticato di un host Linux via SSH con comandi fissi di sola lettura: release, pacchetti dpkg/rpm/apk per osv-lookup, porte in ascolto, aggiornamenti di sicurezza, riavvio richiesto e sshd -T solo con sudo -n. Chiave host obbligatoria. Finding host-config e os-eol.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Host","description":"IP o hostname. Vuoto = preso dal nodo a monte"},
    "host_path":{"type":"string","title":"Host dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. host"},
    "port":{"type":"integer","title":"Porta SSH","default":22,"minimum":1,"maximum":65535},
    "user":{"type":"string","title":"Utente","description":"Account in sola lettura dedicato all'inventario"},
    "password_env":{"type":"string","title":"Password da variabile d'ambiente","description":"Nome della variabile, es. INVENTORY_SSH_PASSWORD. Va elencata in PLUGIN_ENV_ALLOW"},
    "private_key_env":{"type":"string","title":"Chiave privata da variabile d'ambiente","description":"Nome della variabile con la chiave in formato PEM o OpenSSH"},
    "passphrase_env":{"type":"string","title":"Passphrase della chiave","description":"Nome della variabile con la passphrase, se la chiave è cifrata"},
    "known_hosts":{"type":"string","title":"known_hosts","format":"textarea","description":"Righe known_hosts con le chiavi attese degli host (anche hashed). Obbligatorio questo o host_key_fingerprints"},
    "host_key_fingerprints":{"type":"array","title":"Impronte della chiave host","items":{"type":"string"},"description":"Impronte SHA256:... accettate (ssh-keygen -lf)"},
    "checks":{"type":"array","title":"Controlli","items":{"type":"string","enum":["packages","listening","updates","reboot","sshd"]},"description":"Vuoto = tutti tranne sshd"},
    "sudo":{"type":"boolean","title":"sudo -n per sshd -T","default":false,"description":"Permette il solo comando sudo -n sshd -T, senza password"},
    "osv_names":{"type":"string","title":"Nomi per OSV","enum":["source","binary"],"default":"source","description":"source = pacchetto sorgente, il nome con cui OSV indicizza le distribuzioni"},
    "max_packages":{"type":"integer","title":"Massimo pacchetti","default":20000,"minimum":1,"maximum":100000},
    "skip_eol":{"type":"boolean","title":"Salta il controllo EOL","default":false},
    "eol_source":{"type":"string","title":"Fonte EOL","enum":["online","embedded"],"default":"online"},
    "timeout_ms":{"type":"integer","title":"Timeout di connessione (ms)","default":15000,"minimum":1,"maximum":60000},
    "command_timeout_ms":{"type":"integer","title":"Timeout per comando (ms)","default":60000,"minimum":1,"maximum":300000}
  },
  "required":["user"]
}`),
		Inputs: []plugincontract.Port{
			{Name: "host", Type: plugincontract.TypeAny, Description: "Host da inventariare: stringa o oggetto (vedi host_path), uno per giro a valle di split o csv"},
		},
		Outputs: []plugincontract.Port{
			{Name: "packages", Type: "inventory", Description: "Pacchetti installati con versione ed ecosistema OSV, nella forma di package-inventory"},
			{Name: "listening", Type: "portlist", Description: "Porte TCP in ascolto su indirizzi non di loopback"},
			{Name: "facts", Type: plugincontract.TypeAny, Description: "Release, kernel, socket in ascolto, aggiornamenti, riavvio, sshd ed esito dei controlli"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding host-config e os-eol"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"check", "value", "severity", "note"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Vulnerabilità dei pacchetti di un server Debian",
				Description: "Entra con una chiave dedicata e verifica la chiave host con known_hosts. L'uscita packages porta l'ecosistema Debian:12 e i nomi sorgente: osv-lookup cerca le vulnerabilità, kev-check e risk-score le ordinano, jira-ticket apre i ticket.",
				Config:      json.RawMessage(`{"host":"web01.example.com","user":"inventory","private_key_env":"INVENTORY_SSH_KEY","known_hosts":"web01.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9mJwjrTzgD6zEii7xtoqab8UqCDXk9SMKU5UllFOqA"}`),
				Chain:       []string{"ssh-host-inventory", "osv-lookup", "kev-check", "risk-score", "jira-ticket"},
			},
			{
				Title:       "Porte in ascolto contro quelle viste da fuori",
				Description: "Solo socket in ascolto e release. expect confronta l'uscita listening con le porte aperte di port-scan: una porta in ascolto che port-scan non vede è filtrata dal firewall, una che vede e l'host no è un altro host o un NAT.",
				Config:      json.RawMessage(`{"user":"inventory","password_env":"INVENTORY_SSH_PASSWORD","host_key_fingerprints":["SHA256:OI2JPrrTzKPRMkpK6QWOgtMKFpSVO98S/tJkxjhip6c"],"checks":["listening"]}`),
				Chain:       []string{"port-scan", "ssh-host-inventory", "expect", "alert"},
			},
			{
				Title:       "Igiene del parco Linux con sshd -T",
				Description: "Un csv con colonna host fa girare il nodo una volta per server. Con sudo attivo, l'utente deve poter lanciare solo sshd -T senza password (regola NOPASSWD in sudoers). collect riunisce aggiornamenti in attesa, riavvii e configurazioni sshd deboli in un report.",
				Config:      json.RawMessage(`{"host_path":"host","user":"inventory","private_key_env":"INVENTORY_SSH_KEY","known_hosts":"*.corp.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9mJwjrTzgD6zEii7xtoqab8UqCDXk9SMKU5UllFOqA","sudo":true,"checks":["updates","reboot","sshd"],"eol_source":"embedded"}`),
				Chain:       []string{"csv", "ssh-host-inventory", "collect", "remediation-advisor", "markdown-report"},
			},
		},
		// net:public e net:private: SSH verso l'host della config o del nodo a
		// monte, e con eol_source online endoflife.date; secrets per password,
		// chiave e passphrase da password_env, private_key_env e passphrase_env.
		// Comandi fissi di sola lettura con credenziali vere, quindi niente
		// intrusive.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectSecrets},
	}
}

// adesso e' sostituibile nei test.
var adesso = time.Now

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func main() { serve.Serve(sshhostinventory{}) }
