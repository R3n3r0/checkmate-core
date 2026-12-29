package policy

import (
	"strings"
)

// La lettura di un valore di un campo bersaglio (docs/DESIGN-POLICY.md §6,
// passo 6). Il controllo dei bersagli confronta con gli ambiti l'host che un
// valore indica; se la policy legge un host e il plugin un altro, il
// controllo non vale niente. "ok.example.com:1@evil.com" è il caso tipico:
// net.SplitHostPort dà ok.example.com, url.Parse("https://"+v) di un plugin
// web dà evil.com. Per questo BersaglioDi non prova a capire a tutti i costi:
// ammette solo le forme che ogni lettura ragionevole (net, net/url, nmap,
// curl, i parser WHATWG dei browser) riduce allo stesso host, e per tutto
// il resto dice che il valore è ambiguo. Chi raccoglie i bersagli (nodo,
// agente) tratta un valore ambiguo come un bersaglio che non si può
// verificare: in "applica" il nodo non parte. Nessun DNS.

// Tipi di bersaglio, i valori di "x-target" nel ConfigSchema.
const (
	// TipoHost è il default: un host, un indirizzo, una rete, host:porta o
	// una URL.
	TipoHost = "host"
	// TipoURL, TipoCIDR, TipoHostPorta, TipoDominio e TipoRegistry si
	// leggono come TipoHost: il tipo dice cosa il plugin si aspetta, ma lo
	// stesso valore non si legge in due modi in due campi.
	TipoURL       = "url"
	TipoCIDR      = "cidr"
	TipoHostPorta = "hostport"
	TipoDominio   = "domain"
	TipoRegistry  = "registry"
	// TipoEmail è un destinatario, non un bersaglio di rete: la policy lo
	// ignora (l'agente ne confronta il dominio col perimetro).
	TipoEmail = "email"
	// TipoImmagine è un riferimento a un'immagine di container
	// ([registry/]repository[:tag][@digest]): il bersaglio è il registry.
	TipoImmagine = "image"
)

// TipiBersaglio sono i tipi noti, nell'ordine in cui si documentano. Un
// tipo sconosciuto si legge come TipoHost.
var TipiBersaglio = []string{TipoHost, TipoURL, TipoCIDR, TipoHostPorta, TipoDominio, TipoEmail, TipoImmagine, TipoRegistry}

// RegistryPredefinito è il registry di un'immagine senza registry
// (nginx:1.27, library/nginx): Docker Hub.
const RegistryPredefinito = "docker.io"

// schemiNoti sono gli schemi di URL che si leggono. Uno schema sconosciuto
// è ambiguo: non si sa se dopo "://" c'è un host (git+ssh, file, un
// formato di un tool).
var schemiNoti = map[string]bool{
	"http": true, "https": true, "ws": true, "wss": true,
	"ldap": true, "ldaps": true, "ssh": true, "sftp": true, "telnet": true,
	"smtp": true, "smtps": true, "imap": true, "imaps": true, "pop3": true, "pop3s": true,
	"ftp": true, "ftps": true, "tcp": true, "udp": true, "tls": true,
	"rdp": true, "vnc": true, "smb": true, "snmp": true, "ntp": true, "dns": true,
	"mysql": true, "postgres": true, "postgresql": true, "redis": true, "rediss": true, "mongodb": true,
	"amqp": true, "amqps": true, "mqtt": true, "mqtts": true, "kafka": true,
	"git": true, "rtsp": true, "sip": true, "docker": true, "oci": true,
}

// BersaglioDi riduce v, il valore di un campo bersaglio di tipo tipo, all'host
// (nome in minuscolo senza punto finale, o indirizzo in forma canonica) o
// alla rete (rete è vero, host è la rete canonica) che indica. ok è falso se
// il valore è ambiguo; un valore vuoto, o di TipoEmail, è ok senza host.
//
// Si ammettono, dopo aver tolto gli spazi agli estremi:
//
//   - un hostname di almeno due etichette (lettere, cifre, "-" e "_", al
//     più 63 byte l'una e 253 in tutto, l'ultima non solo cifre né 0x…),
//     o "localhost";
//   - un indirizzo IPv4 in quattro ottetti decimali, un IPv6, anche fra
//     parentesi quadre ([2001:db8::1]); un IPv4-mapped vale come IPv4;
//   - host:porta e [v6]:porta, con la porta di sole cifre fra 1 e 65535;
//   - una rete CIDR con un indirizzo (10.1.0.0/24): mai nome/N;
//   - una URL con uno schema di schemiNoti, senza credenziali, con un host
//     come sopra e la porta numerica; mailto:utente@dominio vale il
//     dominio;
//   - senza schema, host[:porta] seguito da un percorso ("/", "?", "#"),
//     solo se url.Parse("https://"+v) legge lo stesso host.
//
// Si rifiutano: caratteri di controllo, spazi interni e byte non ASCII (un
// nome internazionalizzato si scrive in punycode), '\', '|', '*' (i modelli
// con * stanno negli ambiti, non nei valori), '"', '<', '>', '^', '`',
// '{', '}', '@' fuori da mailto:, '%' nell'host o nella porta (le zone
// IPv6), uno schema sconosciuto, una porta non numerica o vuota, un nome di
// una sola etichetta (si risolve col dominio di ricerca del resolver, che
// la policy non conosce), gli indirizzi scritti in altre forme (decimale
// intero, ottale, esadecimale, meno di quattro ottetti: per inet_aton sono
// IP, per la policy sarebbero nomi).
//
// TipoImmagine legge un riferimento a un'immagine: il registry è il primo
// segmento se contiene '.' o ':' o è "localhost" (letto come host[:porta]),
// altrimenti RegistryPredefinito. Gli altri tipi, anche sconosciuti, si
// leggono come TipoHost.
func BersaglioDi(v, tipo string) (host string, rete bool, ok bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", false, true
	}
	switch strings.ToLower(strings.TrimSpace(tipo)) {
	case TipoEmail:
		return "", false, true
	case TipoImmagine:
		return registryDi(v)
	}
	return bersaglioDi(v)
}

// caratteriAmmessi dice se v ha solo caratteri che un bersaglio può avere:
// ASCII stampabile, senza spazi né i separatori che i parser leggono in modi
// diversi.
func caratteriAmmessi(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte("\\|*\"<>^`{}", c) >= 0 {
			return false
		}
	}
	return true
}

// bersaglioDi è BersaglioDi per TipoHost, con v non vuoto.
func bersaglioDi(v string) (string, bool, bool) {
	if !caratteriAmmessi(v) {
		return "", false, false
	}
	if len(v) > 7 && strings.EqualFold(v[:7], "mailto:") {
		return dominioEmail(v[7:])
	}
	if i := strings.Index(v, "://"); i >= 0 {
		return daURL(v, i)
	}
	if strings.Contains(v, "@") {
		return "", false, false
	}
	return senzaSchema(v)
}

// dominioEmail è il dominio di utente@dominio, letto come un host senza
// porta né percorso.
func dominioEmail(s string) (string, bool, bool) {
	utente, dominio, ok := strings.Cut(s, "@")
	if !ok || utente == "" || strings.ContainsAny(dominio, "@:/?#[]%") {
		return "", false, false
	}
	return hostDi(dominio, false)
}
