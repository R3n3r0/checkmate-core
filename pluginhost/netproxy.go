package pluginhost

import (
	"fmt"
	"net"
	"os"
	"strings"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugins/netguard"
)

// Il proxy netguard per esecuzione: un plugin che lancia uno strumento
// esterno (trivy, nuclei) non controlla le connessioni che lo strumento apre
// da se'. Se il manifest dichiara NetguardProxy, l'host avvia per la durata
// della chiamata un proxy HTTP su 127.0.0.1 con una credenziale casuale, che
// applica netguard a ogni connessione, e ne passa la URL in Input.Proxy.
//
// Il proxy vive nel processo dell'host: il plugin non ha un namespace di rete
// suo (namespace_linux.go), quindi 127.0.0.1 e' lo stesso dentro e fuori dal
// rootfs. Le regole sono quelle dell'host: NETGUARD_BLOCK_PRIVATE vale per il
// proxy se e' nell'ambiente dello scanner, anche se non e' in
// PLUGIN_ENV_ALLOW. Con gli ambiti autorizzati dell'esecuzione
// (Input.NetScope) il proxy rifiuta anche gli host fuori (in "applica") o
// li conta e li scrive nel log a fine esecuzione (in "registra").

// envProxyNetguard spegne il proxy per tutti i plugin (PLUGIN_NETGUARD_PROXY=0):
// gli strumenti tornano a fare rete da soli, con il solo controllo
// preventivo del plugin. Serve dove c'e' un proxy aziendale obbligatorio, che
// il proxy netguard non sa concatenare.
const envProxyNetguard = "PLUGIN_NETGUARD_PROXY"

// proxyNetguardAttivo dice se l'operatore ha lasciato acceso il proxy.
func proxyNetguardAttivo() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(envProxyNetguard))) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

// avviaProxyNetguard e' sostituibile nei test. ambito sono gli ambiti
// autorizzati dell'esecuzione (Input.NetScope), nil senza: il proxy li
// applica a CONNECT e forward come il Dialer del plugin.
var avviaProxyNetguard = func(ambito *netguard.Ambito) (*netguard.Proxy, error) {
	return netguard.AvviaProxy(netguard.OpzioniProxy{Ambito: ambito})
}

// avviaProxyNetguardSuListener avvia il proxy facendolo ascoltare su ln, un
// listener che l'host ha bindato dentro il netns del plugin (netns_linux.go,
// modalità NetnsProxy): così l'unica uscita del netns è il proxy. Il proxy
// chiude ln con sé (OpzioniProxy.Listener). Sostituibile nei test.
var avviaProxyNetguardSuListener = func(ambito *netguard.Ambito, ln net.Listener) (*netguard.Proxy, error) {
	return netguard.AvviaProxy(netguard.OpzioniProxy{Ambito: ambito, Listener: ln})
}

// chiudiProxyNetguard chiude il proxy di una chiamata e scrive nel log le
// destinazioni rifiutate: sono host:porta, mai path o query.
func chiudiProxyNetguard(id string, p *netguard.Proxy) {
	_ = p.Close()
	st := p.Statistiche()
	if st.FuoriAmbito > 0 {
		logger.LogInfo(fmt.Sprintf("proxy netguard di %s: solo registra: %d connessioni fuori dagli ambiti autorizzati lasciate passare (%s)",
			id, st.FuoriAmbito, sanitizeLog(strings.Join(st.DestinazioniFuoriAmbito, ", "))))
	}
	if st.Rifiutate == 0 {
		return
	}
	logger.LogInfo(fmt.Sprintf("proxy netguard di %s: %d connessioni rifiutate su %d (%s)",
		id, st.Rifiutate, st.Rifiutate+st.Connessioni, sanitizeLog(strings.Join(st.Destinazioni, ", "))))
}
