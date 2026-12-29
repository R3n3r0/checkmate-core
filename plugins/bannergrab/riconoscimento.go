package main

import (
	"bytes"
	"regexp"
	"strings"
)

var (
	reSSH       = regexp.MustCompile(`^SSH-([0-9.]+)-(\S+)`)
	reHTTP      = regexp.MustCompile(`^HTTP/[0-9.]+ [0-9]{3}`)
	reServer    = regexp.MustCompile(`(?im)^Server:[ \t]*([^\r\n]+)`)
	reProdVer   = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9 ._-]*?)[/ ]v?([0-9][0-9A-Za-z.+~-]*)`)
	reVersione  = regexp.MustCompile(`[0-9]+(?:\.[0-9A-Za-z]+)+`)
	reCodice220 = regexp.MustCompile(`^220[ -]`)
)

// firme dei server FTP e SMTP noti: nome di nmap (quello che cve-lookup sa
// tradurre in CPE) ed espressione con la versione nel primo gruppo.
var firmeFTP = []struct {
	re   *regexp.Regexp
	nome string
}{
	{regexp.MustCompile(`(?i)vsFTPd ([0-9][0-9.]*)`), "vsftpd"},
	{regexp.MustCompile(`(?i)ProFTPD ([0-9][0-9.a-z]*)`), "ProFTPD"},
	{regexp.MustCompile(`(?i)Pure-FTPd()`), "Pure-FTPd"},
	{regexp.MustCompile(`(?i)FileZilla Server(?: version)? ?([0-9][0-9.a-z]*)?`), "FileZilla ftpd"},
	{regexp.MustCompile(`(?i)Microsoft FTP Service()`), "Microsoft ftpd"},
}

var firmeSMTP = []struct {
	re   *regexp.Regexp
	nome string
}{
	{regexp.MustCompile(`(?i)\bExim ([0-9][0-9.]*)`), "Exim smtpd"},
	{regexp.MustCompile(`(?i)\bPostfix\b()`), "Postfix smtpd"},
	{regexp.MustCompile(`(?i)\bSendmail ([0-9][0-9.]*)`), "Sendmail"},
	{regexp.MustCompile(`(?i)Microsoft ESMTP MAIL Service(?:, Version: ([0-9.]+))?`), "Microsoft Exchange smtpd"},
	{regexp.MustCompile(`(?i)\bOpenSMTPD\b()`), "OpenSMTPD"},
}

// Riconosci ricava servizio, prodotto, versione e un banner leggibile.
func Riconosci(b []byte, porta int) (servizio, prodotto, versione, banner string) {
	if s, p, v, ban, ok := mysql(b); ok {
		return s, p, v, ban
	}
	banner = testo(b)
	prima := banner
	if i := strings.Index(prima, " | "); i >= 0 {
		prima = prima[:i]
	}
	switch {
	case reSSH.MatchString(prima):
		m := reSSH.FindStringSubmatch(prima)
		prodotto, versione = softwareSSH(m[2])
		return "ssh", prodotto, versione, banner
	case reHTTP.MatchString(prima):
		if m := reServer.FindStringSubmatch(string(b)); m != nil {
			prodotto, versione = serverHTTP(strings.TrimSpace(pulisci(m[1])))
		}
		return "http", prodotto, versione, banner
	case strings.HasPrefix(prima, "+OK"):
		if strings.Contains(strings.ToLower(banner), "dovecot") {
			prodotto = "Dovecot pop3d"
		}
		return "pop3", prodotto, "", banner
	case strings.HasPrefix(prima, "* OK"):
		l := strings.ToLower(banner)
		switch {
		case strings.Contains(l, "dovecot"):
			prodotto = "Dovecot imapd"
		case strings.Contains(l, "cyrus"):
			prodotto = "Cyrus imapd"
			versione = reVersione.FindString(banner)
		case strings.Contains(l, "courier"):
			prodotto = "Courier Imapd"
		}
		return "imap", prodotto, versione, banner
	case strings.HasPrefix(prima, "-DENIED Redis") || strings.HasPrefix(prima, "-NOAUTH") ||
		(strings.HasPrefix(prima, "-") && strings.Contains(prima, "Redis")):
		return "redis", "Redis key-value store", "", banner
	case reCodice220.MatchString(prima):
		l := strings.ToUpper(banner)
		smtp := strings.Contains(l, "SMTP") || strings.Contains(l, "MAIL")
		ftp := strings.Contains(l, "FTP")
		if ftp && (!smtp || porta == 21) || (!smtp && porta == 21) {
			prodotto, versione = firma(banner, firmeFTP)
			return "ftp", prodotto, versione, banner
		}
		if smtp || porta == 25 || porta == 465 || porta == 587 {
			prodotto, versione = firma(banner, firmeSMTP)
			return "smtp", prodotto, versione, banner
		}
	}
	return "", "", "", banner
}

func firma(banner string, firme []struct {
	re   *regexp.Regexp
	nome string
}) (string, string) {
	for _, f := range firme {
		if m := f.re.FindStringSubmatch(banner); m != nil {
			v := ""
			if len(m) > 1 {
				v = m[1]
			}
			return f.nome, v
		}
	}
	return "", ""
}

// softwareSSH divide "OpenSSH_9.6p1" in prodotto e versione con i nomi di nmap.
func softwareSSH(sw string) (string, string) {
	nome, ver, _ := strings.Cut(sw, "_")
	switch strings.ToLower(nome) {
	case "openssh":
		return "OpenSSH", ver
	case "dropbear":
		return "Dropbear sshd", ver
	case "":
		return "", ""
	}
	return nome, ver
}

// serverHTTP traduce l'header Server nei nomi di nmap.
func serverHTTP(s string) (string, string) {
	m := reProdVer.FindStringSubmatch(s)
	if m == nil {
		return tronca(s, 80), ""
	}
	nome, ver := strings.TrimSpace(m[1]), m[2]
	switch strings.ToLower(nome) {
	case "apache":
		return "Apache httpd", ver
	case "nginx":
		return "nginx", ver
	case "microsoft-iis":
		return "Microsoft IIS httpd", ver
	case "lighttpd":
		return "lighttpd", ver
	case "jetty":
		return "Jetty", ver
	}
	return nome, ver
}

// mysql riconosce il pacchetto di handshake (protocollo 10) o il pacchetto
// d'errore che MySQL e MariaDB mandano appena connessi.
func mysql(b []byte) (string, string, string, string, bool) {
	if len(b) < 5 || b[3] != 0 {
		return "", "", "", "", false
	}
	n := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
	if n < 2 || n > 1<<16 {
		return "", "", "", "", false
	}
	corpo := b[4:]
	if len(corpo) > n {
		corpo = corpo[:n]
	}
	switch corpo[0] {
	case 0x0a:
		fine := bytes.IndexByte(corpo[1:], 0)
		if fine < 1 || fine > 100 {
			return "", "", "", "", false
		}
		v := string(corpo[1 : 1+fine])
		if pulisci(v) != v {
			return "", "", "", "", false
		}
		prodotto, versione := "MySQL", v
		if strings.Contains(strings.ToLower(v), "mariadb") {
			prodotto = "MariaDB"
			versione = strings.TrimPrefix(v, "5.5.5-")
		}
		if i := strings.IndexByte(versione, '-'); i > 0 {
			versione = versione[:i]
		}
		return "mysql", prodotto, versione, "mysql handshake, versione " + tronca(v, 100), true
	case 0xff:
		if len(corpo) < 4 {
			return "", "", "", "", false
		}
		msg := testo(corpo[3:])
		if !strings.Contains(strings.ToLower(msg), "mysql") && !strings.Contains(strings.ToLower(msg), "mariadb") {
			return "", "", "", "", false
		}
		return "mysql", "", "", "mysql errore: " + msg, true
	}
	return "", "", "", "", false
}
