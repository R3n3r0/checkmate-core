package main

import (
	"strconv"

	"go-va-continous-scanner/plugincontract"
)

// Completo dice se ogni controllo attivo che puo' produrre finding ha avuto
// un esito certo. Basta un controllo incerto (comando fallito, fonte EOL
// irraggiungibile) per non emettere l'uscita findings: una lista parziale
// farebbe risolvere i finding di quel controllo come se fossero corretti.
// packages e listening non producono finding e non contano.
func (inv *Inventario) Completo(o opzioni) (bool, string) {
	if inv.Sistema == nil {
		return false, "release non letta (" + inv.ErroreSistema + ")"
	}
	if !o.cfg.SaltaEOL && inv.ErroreEOL != "" {
		return false, "controllo EOL incerto: " + inv.ErroreEOL
	}
	if o.controlli[ctrlUpdate] && inv.ErroreAggiornamenti != "" {
		return false, "aggiornamenti incerti: " + inv.ErroreAggiornamenti
	}
	if o.controlli[ctrlRiavvio] && inv.ErroreRiavvio != "" {
		return false, "riavvio incerto: " + inv.ErroreRiavvio
	}
	if o.controlli[ctrlSSHD] && inv.ErroreSSHD != "" {
		return false, "sshd incerto: " + inv.ErroreSSHD
	}
	return true, ""
}

// regolaSSHD e' un controllo sulla configurazione effettiva di sshd. debole
// dice se il valore e' un problema; i valori di sshd -T sono gia' in
// minuscolo per le parole chiave.
type regolaSSHD struct {
	chiave   string // chiave di sshd -T
	key      string // parte finale della Key del finding
	sev      plugincontract.Severity
	titolo   string
	dettagli string
	debole   func(v string) bool
}

var regoleSSHD = []regolaSSHD{
	{
		chiave: "permitrootlogin", key: "permit-root-login", sev: plugincontract.SeverityMedium,
		titolo:   "sshd accetta il login di root con password",
		dettagli: "PermitRootLogin yes permette a root di entrare con la password: e' il bersaglio di ogni attacco a dizionario. Impostare PermitRootLogin no (o prohibit-password se servono le chiavi) e usare account nominativi con sudo.",
		debole:   func(v string) bool { return v == "yes" },
	},
	{
		chiave: "permitemptypasswords", key: "permit-empty-passwords", sev: plugincontract.SeverityHigh,
		titolo:   "sshd accetta password vuote",
		dettagli: "PermitEmptyPasswords yes lascia entrare gli account senza password. Impostare PermitEmptyPasswords no.",
		debole:   func(v string) bool { return v == "yes" },
	},
	{
		chiave: "passwordauthentication", key: "password-authentication", sev: plugincontract.SeverityLow,
		titolo:   "sshd accetta l'autenticazione con password",
		dettagli: "PasswordAuthentication yes espone gli account ad attacchi a dizionario e al riuso di password trapelate. Dove possibile usare solo le chiavi (PasswordAuthentication no) o un secondo fattore.",
		debole:   func(v string) bool { return v == "yes" },
	},
	{
		chiave: "x11forwarding", key: "x11-forwarding", sev: plugincontract.SeverityLow,
		titolo:   "sshd permette l'inoltro X11",
		dettagli: "X11Forwarding yes su un server non serve quasi mai e allarga la superficie verso il client che si collega. Impostare X11Forwarding no.",
		debole:   func(v string) bool { return v == "yes" },
	},
	{
		chiave: "maxauthtries", key: "max-auth-tries", sev: plugincontract.SeverityLow,
		titolo:   "sshd concede molti tentativi di autenticazione per connessione",
		dettagli: "MaxAuthTries oltre 6 rende piu' economici gli attacchi a dizionario. Il valore consigliato dai benchmark CIS e' 4 o meno.",
		debole: func(v string) bool {
			n, err := strconv.Atoi(v)
			return err == nil && n > 6
		},
	},
	{
		chiave: "hostbasedauthentication", key: "hostbased-authentication", sev: plugincontract.SeverityMedium,
		titolo:   "sshd accetta l'autenticazione basata sull'host",
		dettagli: "HostbasedAuthentication yes fa fidare il server di altri host invece che degli utenti. Impostare HostbasedAuthentication no.",
		debole:   func(v string) bool { return v == "yes" },
	},
}

// chiaviFattiSSHD sono le chiavi di sshd -T riportate nei facts: quelle delle
// regole e poche altre utili all'analisi. Il resto (percorsi delle chiavi
// host, comandi) non serve a valle.
var chiaviFattiSSHD = []string{
	"permitrootlogin", "permitemptypasswords", "passwordauthentication", "kbdinteractiveauthentication",
	"pubkeyauthentication", "x11forwarding", "maxauthtries", "hostbasedauthentication",
	"allowtcpforwarding", "permittunnel", "port", "listenaddress", "loglevel", "usepam",
}
