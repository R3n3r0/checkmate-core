// tls-deep esamina a fondo la configurazione TLS di un servizio, su tutti
// gli indirizzi A/AAAA del nome:
//
//   - per ogni versione (SSLv3, TLS 1.0-1.3) le cipher suite accettate, con
//     ClientHello scritti a mano che offrono anche le suite che crypto/tls non
//     conosce (EXPORT, NULL, anon, RC4, DES), e se il server impone il
//     proprio ordine;
//   - il JARM, l'impronta attiva dello stack TLS;
//   - la revoca del certificato, CRL prima di tutto e OCSP solo in mancanza;
//   - facoltativamente lo SHA-1 del certificato contro la SSLBL di abuse.ch.
//
// Oltre al TLS implicito (443, 465, 990, 993, 995, 636 e ogni altra porta)
// parla STARTTLS con SMTP, IMAP, POP3, FTP, LDAP e PostgreSQL.
//
// Un'enumerazione costa circa cento handshake per indirizzo: c'e' un tetto
// per indirizzo (max_handshakes) e una pausa facoltativa, per non far
// scattare un IDS. Se un'enumerazione resta parziale (tetto, tempo, rete) il
// nodo non emette l'uscita findings: i finding aperti restano aperti.
//
// Tutte le connessioni passano da netguard; nessun handshake viene completato
// tranne quello che legge il certificato.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type tlsdeep struct{}

func (tlsdeep) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "tls-deep",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Esame TLS completo su tutti gli indirizzi di un nome: cipher suite accettate per versione (anche SSLv3, EXPORT, RC4, 3DES) e ordine del server, JARM, revoca CRL-first, STARTTLS per SMTP, IMAP, POP3, FTP, LDAP e PostgreSQL. Tetto di handshake per IP; finding tls-cipher, tls-protocol, tls-revocation.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Host","description":"Hostname, IP o URL (https://host:porta). Vuoto = preso dal nodo a monte"},
    "host_path":{"type":"string","title":"Host dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. host"},
    "ports":{"type":"array","title":"Porte","items":{"type":"integer","minimum":1,"maximum":65535},"maxItems":10,"description":"Vuoto = quella della URL, altrimenti 443. 25, 587, 143, 110, 21, 389 e 5432 parlano STARTTLS; 465, 993, 995, 990, 636 e le altre TLS implicito"},
    "starttls":{"type":"object","title":"Servizio per porta","additionalProperties":{"type":"string","enum":["tls","smtp","imap","pop3","ftp","ldap","postgres","smtps","imaps","pop3s","ftps","ldaps"]},"description":"Per le porte non standard, es. {\"2525\":\"smtp\"}"},
    "sni":{"type":"string","title":"SNI","description":"Nome presentato al server. Vuoto = l'host, se non e' un IP"},
    "versions":{"type":"array","title":"Versioni","items":{"type":"string","enum":["ssl3","tls1.0","tls1.1","tls1.2","tls1.3"]},"description":"Vuoto = tutte"},
    "all_addresses":{"type":"boolean","title":"Tutti gli indirizzi","default":true,"description":"Esamina ogni A/AAAA del nome, non solo il primo"},
    "max_addresses":{"type":"integer","title":"Massimo indirizzi","default":4,"minimum":1,"maximum":16},
    "max_handshakes":{"type":"integer","title":"Handshake per indirizzo e porta","default":150,"minimum":20,"maximum":400,"description":"Oltre, l'enumerazione e' parziale e i finding non vengono emessi"},
    "delay_ms":{"type":"integer","title":"Pausa fra handshake (ms)","default":0,"minimum":0,"maximum":2000},
    "jarm":{"type":"boolean","title":"Calcola JARM","default":true,"description":"Dieci handshake in piu', solo sulle porte a TLS implicito"},
    "revocation":{"type":"boolean","title":"Controlla la revoca","default":true,"description":"CRL del certificato, OCSP solo se manca la CRL"},
    "sslbl":{"type":"boolean","title":"SSL Blacklist di abuse.ch","default":false,"description":"Confronta lo SHA-1 del certificato con i certificati dei C&C noti"},
    "sslbl_key_env":{"type":"string","title":"Auth-Key abuse.ch da variabile d'ambiente","description":"Facoltativa. Nome della variabile, da elencare in PLUGIN_ENV_ALLOW"},
    "handshake_timeout_ms":{"type":"integer","title":"Timeout per handshake (ms)","default":5000,"minimum":1,"maximum":30000},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":300000,"minimum":1,"maximum":900000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "host", Type: plugincontract.TypeAny, Description: "Host da esaminare (stringa o oggetto, vedi host_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "tlsdeepresult", Description: "Per porta e indirizzo: versioni, suite accettate, ordine del server, JARM, revoca, handshake usati, avvisi"},
			{Name: "jarm", Type: plugincontract.TypeAny, Description: "Le impronte JARM: host, address, port, jarm. Per change-watch"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding tls-cipher, tls-protocol (servizi STARTTLS e SSLv3), tls-revocation e threat-intel (SSLBL). Assente se un'enumerazione e' parziale"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"port", "address", "check", "outcome", "severity", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Suite TLS dei server cloud per PCI DSS",
				Description: "cloud-inventory manda un asset pubblico per giro e tls-deep ne legge l'host dal campo host, poi enumera le suite su ogni indirizzo: le suite deboli (3DES, RC4, RSA senza forward secrecy) diventano finding tls-cipher, che compliance-map riporta al requisito PCI DSS 4.2.1 prima di defectdojo-push.",
				Config:      json.RawMessage(`{"host_path":"host","jarm":false,"delay_ms":50}`),
				Chain:       []string{"cloud-inventory", "tls-deep", "compliance-map", "defectdojo-push"},
			},
			{
				Title:       "Server di posta con STARTTLS",
				Description: "SMTP in ingresso e in invio, IMAP e POP3 con STARTTLS, più le porte a TLS implicito: TLS 1.0 su un servizio di posta diventa un finding tls-protocol, una suite EXPORT un tls-cipher high. Il JARM si calcola solo sulle porte a TLS implicito.",
				Config:      json.RawMessage(`{"host":"mail.example.com","ports":[25,587,465,143,993,110,995],"revocation":true}`),
				Chain:       []string{"tls-deep", "finding-filter", "notify"},
			},
			{
				Title:       "JARM e certificati dei C&C noti",
				Description: "Solo le versioni moderne, con il JARM di ogni indirizzo e il certificato confrontato con la SSL Blacklist di abuse.ch: un certificato di un C&C noto su un proprio host diventa un finding threat-intel high. Il JARM nella porta jarm e nel report raggruppa gli host con lo stesso stack TLS e mostra quando uno stack cambia.",
				Config:      json.RawMessage(`{"host":"www.example.com","versions":["tls1.2","tls1.3"],"sslbl":true}`),
				Chain:       []string{"tls-deep", "finding-filter", "markdown-report"},
			},
			{
				Title:       "Servizio interno su porta non standard",
				Description: "Un PostgreSQL e un LDAP interni raggiunti per IP, con il nome da presentare in sni e una pausa fra gli handshake per non allarmare l'IDS; starttls dice che la 6432 è un PostgreSQL (pgbouncer).",
				Config:      json.RawMessage(`{"host":"10.0.0.15","ports":[6432,389],"starttls":{"6432":"postgres"},"sni":"db.intranet.example","delay_ms":200,"max_handshakes":200}`),
				Chain:       []string{"tls-deep", "risk-score", "markdown-report"},
			},
		},
		// net:public e net:private: handshake verso tutti gli IP del nome della
		// config o del nodo a monte, più CRL e OCSP indicati dal certificato e
		// SSLBL; intrusive perché enumera le cipher suite per versione e manda i
		// dieci ClientHello di JARM, molti handshake per IP; secrets per
		// sslbl_key_env.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive, plugincontract.EffectSecrets},
	}
}

var Plugin plugincontract.Plugin = tlsdeep{}

func main() { serve.Serve(Plugin) }
