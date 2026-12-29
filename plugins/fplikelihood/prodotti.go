package main

import "strings"

// --- prodotti → pacchetti -------------------------------------------------

// sorgenti e' il nome del pacchetto sorgente per famiglia.
type sorgenti struct{ deb, rh string }

// pacchettiProdotto collega i prodotti dei CPE (vendor:product) e i nomi di
// nmap ai pacchetti sorgente delle distribuzioni. Solo i servizi di rete
// piu' comuni con un nome sorgente stabile: PHP, PostgreSQL, MySQL e Tomcat
// hanno il numero di versione nel nome del pacchetto e restano fuori (si
// indicano con products).
var pacchettiProdotto = map[string]sorgenti{
	"openbsd:openssh":       {"openssh", "openssh"},
	"apache:http_server":    {"apache2", "httpd"},
	"nginx:nginx":           {"nginx", "nginx"},
	"f5:nginx":              {"nginx", "nginx"},
	"openssl:openssl":       {"openssl", "openssl"},
	"isc:bind":              {"bind9", "bind"},
	"postfix:postfix":       {"postfix", "postfix"},
	"exim:exim":             {"exim4", ""},
	"dovecot:dovecot":       {"dovecot", "dovecot"},
	"samba:samba":           {"samba", "samba"},
	"beasts:vsftpd":         {"vsftpd", "vsftpd"},
	"proftpd:proftpd":       {"proftpd-dfsg", ""},
	"squid-cache:squid":     {"squid", "squid"},
	"lighttpd:lighttpd":     {"lighttpd", "lighttpd"},
	"haproxy:haproxy":       {"haproxy", "haproxy"},
	"sudo_project:sudo":     {"sudo", "sudo"},
	"haxx:curl":             {"curl", "curl"},
	"gnu:glibc":             {"glibc", "glibc"},
	"linux:linux_kernel":    {"linux", "kernel"},
	"openldap:openldap":     {"openldap", "openldap"},
	"thekelleys:dnsmasq":    {"dnsmasq", "dnsmasq"},
	"ntp:ntp":               {"ntp", "ntp"},
	"tuxfamily:chrony":      {"chrony", "chrony"},
	"redis:redis":           {"redis", "redis"},
	"memcached:memcached":   {"memcached", "memcached"},
	"openprinting:cups":     {"cups", "cups"},
	"apple:cups":            {"cups", "cups"},
	"isc:dhcp":              {"isc-dhcp", "dhcp"},
	"rsyslog:rsyslog":       {"rsyslog", "rsyslog"},
	"net-snmp:net-snmp":     {"net-snmp", "net-snmp"},
	"openvpn:openvpn":       {"openvpn", "openvpn"},
	"cyrus:sasl":            {"cyrus-sasl2", "cyrus-sasl"},
	"gnupg:libgcrypt":       {"libgcrypt20", "libgcrypt"},
	"xmlsoft:libxml2":       {"libxml2", "libxml2"},
	"mit:kerberos_5":        {"krb5", "krb5"},
	"gnu:bash":              {"bash", "bash"},
	"polkit_project:polkit": {"policykit-1", "polkit"},
}

// nomiNmap collega i prodotti come li scrive nmap (in minuscolo) alla voce
// della tabella.
var nomiNmap = map[string]string{
	"openssh": "openbsd:openssh", "apache httpd": "apache:http_server", "nginx": "nginx:nginx",
	"isc bind": "isc:bind", "postfix smtpd": "postfix:postfix", "exim smtpd": "exim:exim",
	"dovecot imapd": "dovecot:dovecot", "dovecot pop3d": "dovecot:dovecot", "samba smbd": "samba:samba",
	"vsftpd": "beasts:vsftpd", "proftpd": "proftpd:proftpd", "squid http proxy": "squid-cache:squid",
	"lighttpd": "lighttpd:lighttpd", "haproxy": "haproxy:haproxy", "dnsmasq": "thekelleys:dnsmasq",
	"redis key-value store": "redis:redis", "memcached": "memcached:memcached", "cups": "openprinting:cups",
	"openldap": "openldap:openldap", "openvpn": "openvpn:openvpn", "net-snmp": "net-snmp:net-snmp",
}

// prodottoCPE ritorna "vendor:product" di un CPE 2.3 (cpe:2.3:a:openbsd:openssh:...)
// o 2.2 (cpe:/a:openbsd:openssh:...).
func prodottoCPE(c string) string {
	c = strings.ToLower(strings.TrimSpace(c))
	var parti []string
	switch {
	case strings.HasPrefix(c, "cpe:2.3:"):
		parti = strings.Split(c, ":")
		if len(parti) < 5 {
			return ""
		}
		parti = parti[3:5]
	case strings.HasPrefix(c, "cpe:/"):
		parti = strings.Split(strings.TrimPrefix(c, "cpe:/"), ":")
		if len(parti) < 3 {
			return ""
		}
		parti = parti[1:3]
	default:
		return ""
	}
	if parti[0] == "" || parti[1] == "" || parti[0] == "*" || parti[1] == "*" {
		return ""
	}
	return parti[0] + ":" + parti[1]
}

// cpeDi elenca i CPE delle evidenze (stringa o lista).
func cpeDi(ev map[string]any) []string {
	var out []string
	switch t := ev["cpe"].(type) {
	case string:
		out = append(out, t)
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	if s, ok := ev["cpes"].([]any); ok {
		for _, x := range s {
			if c, ok := x.(string); ok {
				out = append(out, c)
			}
		}
	}
	if len(out) > 10 {
		out = out[:10]
	}
	return out
}
