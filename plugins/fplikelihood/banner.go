package main

import (
	"regexp"
	"strings"
)

// --- banner ---------------------------------------------------------------

var (
	// "OpenSSH_9.2p1 Debian-2+deb12u3", "9.2p1 Debian 2+deb12u3".
	regexBannerDebian = regexp.MustCompile(`([0-9][0-9A-Za-z.~+]*)[ _-]Debian[ -]([0-9][0-9A-Za-z.~+]*)`)
	// "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10".
	regexBannerUbuntu = regexp.MustCompile(`([0-9][0-9A-Za-z.~+]*)[ _-]Ubuntu[ -]([0-9][0-9A-Za-z.~+]*ubuntu[0-9A-Za-z.~+]*)`)
	regexDebNN        = regexp.MustCompile(`[+~]deb(\d{1,2})u\d+`)
	regexUbuntuNN     = regexp.MustCompile(`[.~](\d{2}\.(?:04|10))(?:\.\d+)*$`)
)

// IndizioBanner cerca nel testo di un servizio la versione del pacchetto di
// una distribuzione. Funziona solo dove il pacchetto scrive la propria
// revisione nel banner (OpenSSH di Debian e Ubuntu): "Apache/2.4.57
// (Debian)" non ha revisione e non da' indizi. La versione non ha l'epoca;
// la release c'e' solo se la revisione la nomina (+deb12u3, ~22.04.1).
func IndizioBanner(testo string) (Distro, string, bool) {
	if m := regexBannerUbuntu.FindStringSubmatch(testo); m != nil {
		d := Distro{Famiglia: famUbuntu}
		if r := regexUbuntuNN.FindStringSubmatch(m[2]); r != nil {
			d.Release = r[1]
		}
		return d, m[1] + "-" + m[2], true
	}
	if m := regexBannerDebian.FindStringSubmatch(testo); m != nil {
		d := Distro{Famiglia: famDebian}
		if r := regexDebNN.FindStringSubmatch(m[2]); r != nil {
			d.Release = strings.TrimLeft(r[1], "0")
		}
		return d, m[1] + "-" + m[2], true
	}
	return Distro{}, "", false
}
