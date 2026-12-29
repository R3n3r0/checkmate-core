// Package netguard e' la difesa SSRF condivisa dai plugin che aprono
// connessioni verso destinazioni scelte da chi scrive il workflow (http,
// notify, llm-router, reach).
//
// Questo e' uno scanner: raggiungere la rete interna e il loopback e' un uso
// legittimo, e per default resta permesso. Non e' mai legittimo invece
// raggiungere gli endpoint di metadata dei cloud (169.254.169.254 e simili),
// che consegnano le credenziali della macchina a chiunque li interroghi.
//
// Il controllo avviene nel Control del net.Dialer, cioe' sull'indirizzo GIA'
// risolto, subito prima della connect: un nome che risolve in un indirizzo
// diverso fra la validazione e l'uso (DNS rebinding) o un redirect verso un
// indirizzo vietato vengono fermati comunque, perche' ogni redirect ridialoga
// e ripassa di qui.
//
// L'operatore puo' chiedere un blocco piu' stretto — anche loopback, reti
// private e CGNAT — con NETGUARD_BLOCK_PRIVATE=1. I plugin ricevono solo le
// variabili elencate in PLUGIN_ENV_ALLOW: perche' abbia effetto, la variabile
// va aggiunta anche li'.
//
// Limite noto: se l'operatore configura un proxy (HTTP_PROXY/HTTPS_PROXY, che
// anch'essi devono passare da PLUGIN_ENV_ALLOW) la connessione va al proxy, e
// il controllo vede l'indirizzo del proxy, non quello della destinazione.
//
// Per i binari esterni che aprono le connessioni da se' (trivy, nuclei) c'e'
// il proxy netguard locale (proxy.go): l'host lo avvia per ogni esecuzione di
// un plugin che lo dichiara, e il proxy applica queste stesse regole a ogni
// connessione dello strumento.
//
// Con un team in modalita' "applica" della policy, l'host passa a ogni
// esecuzione anche gli ambiti autorizzati del team (ambito.go): il Dialer,
// e quindi Transport, Client, i redirect e il proxy, rifiuta un host che non
// ci sta, confrontando il nome prima della risoluzione.
package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
)

// EnvBloccaPrivati e' la variabile con cui l'operatore attiva il blocco stretto.
const EnvBloccaPrivati = "NETGUARD_BLOCK_PRIVATE"

// MaxRedirect e' il numero massimo di redirect seguiti da Client. Una catena
// piu' lunga e' quasi sempre un loop, o un tentativo di far rimbalzare la
// richiesta finche' non trova una destinazione che passa.
const MaxRedirect = 5

// ErrBloccato e' l'errore (avvolto) di ogni connessione rifiutata: chi chiama
// puo' riconoscerlo con errors.Is.
var ErrBloccato = errors.New("destinazione bloccata da netguard")

var (
	// metadata sono gli endpoint noti dei servizi di metadata: AWS/GCP/Azure/
	// OpenStack (169.254.169.254), AWS su IPv6 (fd00:ec2::254), Alibaba
	// (100.100.100.200). Bloccati sempre, anche fuori dal link-local.
	metadata = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("fd00:ec2::254"),
		netip.MustParseAddr("100.100.100.200"),
	}
	// sempre sono le reti mai legittime come destinazione: il link-local, dove
	// vivono i metadata di quasi tutti i cloud.
	sempre = []netip.Prefix{
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("fe80::/10"),
	}
	// private sono le reti aggiunte dal blocco stretto.
	private = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("fc00::/7"),
	}
	// nat64 e' il prefisso NAT64 well-known: 64:ff9b::a9fe:a9fe arriva a
	// 169.254.169.254 passando per il traduttore, e va trattato come tale.
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
)

// BloccoStretto dice se l'operatore ha attivato il blocco di loopback e reti
// private. Si rilegge a ogni chiamata: costa poco e i test possono cambiarlo.
func BloccoStretto() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvBloccaPrivati))) {
	case "1", "true", "yes", "si", "sì":
		return true
	}
	return false
}

// Verifica ritorna un errore se ip non e' una destinazione ammessa.
func Verifica(ip netip.Addr) error {
	ip = ip.Unmap().WithZone("")
	if nat64.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	for _, m := range metadata {
		if ip == m {
			return fmt.Errorf("%w (%s e' un endpoint di metadata cloud)", ErrBloccato, ip)
		}
	}
	for _, p := range sempre {
		if p.Contains(ip) {
			return fmt.Errorf("%w (%s e' link-local)", ErrBloccato, ip)
		}
	}
	if BloccoStretto() {
		for _, p := range private {
			if p.Contains(ip) {
				return fmt.Errorf("%w (%s e' privato o loopback, e %s e' attivo)", ErrBloccato, ip, EnvBloccaPrivati)
			}
		}
	}
	return nil
}

// Controlla ha la firma di net.Dialer.Control: address e' l'indirizzo IP:porta
// gia' risolto su cui sta per partire la connect.
func Controlla(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		// Il Control riceve sempre un IP: se non lo e', meglio rifiutare che
		// lasciar passare qualcosa che non si e' potuto controllare.
		return fmt.Errorf("%w (indirizzo %q non interpretabile)", ErrBloccato, address)
	}
	return Verifica(ip)
}
