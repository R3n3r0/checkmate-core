package main

import (
	"regexp"
	"strings"
)

// opensshPatch riconosce le versioni di OpenSSH come "8.2p1": nel dizionario
// NVD la "p1" sta nel componente update ("openssh:8.2:p1"), mentre nmap la
// lascia nella versione.
var opensshPatch = regexp.MustCompile(`^([0-9]+\.[0-9]+)(p[0-9]+)$`)

// Normalizza adatta le convenzioni di nmap a quelle del dizionario NVD dove
// sono note e diverse.
func (c CPE) Normalizza() CPE {
	if c[cVendor] == "openbsd" && c[cProduct] == "openssh" && (c[cUpdate] == "*" || c[cUpdate] == "") {
		if m := opensshPatch.FindStringSubmatch(c[cVersion]); m != nil {
			c[cVersion], c[cUpdate] = m[1], m[2]
		}
	}
	return c
}

// ConVersione dice se il CPE indica una versione precisa: senza, la ricerca
// riporterebbe ogni CVE mai pubblicata sul prodotto.
func (c CPE) ConVersione() bool {
	v := c[cVersion]
	return v != "*" && v != "-" && v != "" && !strings.ContainsAny(v, "*?")
}

// versioneTesto ripulisce la versione riportata da nmap: "8.2p1 Ubuntu
// 4ubuntu0.5" diventa "8.2p1".
func versioneTesto(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.IndexAny(v, " \t("); i >= 0 {
		v = v[:i]
	}
	return v
}

// prodottiNoti traduce i nomi di prodotto di nmap in vendor:product del
// dizionario NVD, per le righe che arrivano senza CPE. La tabella e' corta di
// proposito: un'associazione sbagliata produce CVE di un altro prodotto.
var prodottiNoti = map[string][2]string{
	"openssh":                {"openbsd", "openssh"},
	"apache httpd":           {"apache", "http_server"},
	"apache tomcat":          {"apache", "tomcat"},
	"nginx":                  {"f5", "nginx"},
	"lighttpd":               {"lighttpd", "lighttpd"},
	"microsoft iis httpd":    {"microsoft", "internet_information_services"},
	"vsftpd":                 {"beasts", "vsftpd"},
	"proftpd":                {"proftpd", "proftpd"},
	"pure-ftpd":              {"pureftpd", "pure-ftpd"},
	"exim smtpd":             {"exim", "exim"},
	"postfix smtpd":          {"postfix", "postfix"},
	"dovecot imapd":          {"dovecot", "dovecot"},
	"dovecot pop3d":          {"dovecot", "dovecot"},
	"mysql":                  {"oracle", "mysql"},
	"mariadb":                {"mariadb", "mariadb"},
	"postgresql db":          {"postgresql", "postgresql"},
	"redis key-value store":  {"redis", "redis"},
	"isc bind":               {"isc", "bind"},
	"dnsmasq":                {"thekelleys", "dnsmasq"},
	"samba smbd":             {"samba", "samba"},
	"openssl":                {"openssl", "openssl"},
	"dropbear sshd":          {"dropbear_ssh_project", "dropbear_ssh"},
	"mongodb":                {"mongodb", "mongodb"},
	"elasticsearch rest api": {"elastic", "elasticsearch"},
	"jetty":                  {"eclipse", "jetty"},
	"squid http proxy":       {"squid-cache", "squid"},
	"memcached":              {"memcached", "memcached"},
	"rabbitmq":               {"vmware", "rabbitmq"},
	"haproxy":                {"haproxy", "haproxy"},
}

// cpeDaProdotto costruisce un CPE da prodotto e versione di nmap.
func cpeDaProdotto(prodotto, versione string) (CPE, bool) {
	vp, ok := prodottiNoti[strings.ToLower(strings.TrimSpace(prodotto))]
	v := versioneTesto(versione)
	if !ok || v == "" {
		return CPE{}, false
	}
	conv, err := da22(v)
	if err != nil {
		return CPE{}, false
	}
	c := CPE{"a", vp[0], vp[1], conv, "*", "*", "*", "*", "*", "*", "*"}
	return c, true
}
