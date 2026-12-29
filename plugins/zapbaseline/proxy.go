package main

import (
	"errors"
	"net/url"
	"strconv"

	"go-va-continous-scanner/plugins/netguard"
)

// --- proxy netguard ---

// proxyZAP e' il proxy netguard scomposto per la configurazione di ZAP.
type proxyZAP struct {
	host, utente, password string
	porta                  int
	url                    string
}

// leggiProxy valida la URL del proxy netguard dell'esecuzione. E'
// obbligatoria: ZAP apre le connessioni da se', e senza il proxy uscirebbe
// fuori da netguard.
func leggiProxy(proxy string) (proxyZAP, error) {
	if proxy == "" {
		return proxyZAP{}, errors.New("l'host non ha avviato il proxy netguard (PLUGIN_NETGUARD_PROXY=0?): zap-baseline non parte senza, perché il traffico di ZAP uscirebbe fuori da netguard")
	}
	if err := netguard.ValidaURLProxy(proxy); err != nil {
		return proxyZAP{}, err
	}
	u, err := url.Parse(proxy)
	if err != nil {
		return proxyZAP{}, errors.New("URL del proxy netguard non valida")
	}
	pw, _ := u.User.Password()
	n, _ := strconv.Atoi(u.Port())
	return proxyZAP{host: u.Hostname(), porta: n, utente: u.User.Username(), password: pw, url: proxy}, nil
}
