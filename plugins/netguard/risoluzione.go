package netguard

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
)

// perNome e' la chiave di contesto di PerNome; il valore e' un
// valorePerNome.
type perNome struct{}

// valorePerNome e' il nome di PerNome con gli indirizzi a cui vale.
type valorePerNome struct {
	nome string
	ips  []netip.Addr
}

// PerNome dice ai Dialer di netguard che le connessioni aperte con ctx verso
// uno degli indirizzi ips sono per il nome nome, che il plugin ha risolto da
// se' (per fissare l'indirizzo controllato con Verifica, o per mandare Host e
// SNI del nome a un IP preciso): con un ambito, uno di quegli indirizzi e'
// ammesso se lo e' il nome, alle stesse condizioni di un nome risolto da
// netguard (un indirizzo non pubblico deve stare anche in una voce IP o
// rete). Un IP che non e' fra ips (un redirect a un IP letterale, per
// esempio) si confronta per quello che e'; senza ips PerNome non ammette
// nulla. Non vale per le connessioni a un nome, che si confrontano sempre
// per quello che sono.
func PerNome(ctx context.Context, nome string, ips ...netip.Addr) context.Context {
	v := valorePerNome{nome: hostDellIndirizzo(nome)}
	for _, ip := range ips {
		v.ips = append(v.ips, ip.Unmap().WithZone(""))
	}
	return context.WithValue(ctx, perNome{}, v)
}

// nomeDiPerNome ritorna il nome di PerNome per l'IP ip, se il nome sta
// nell'ambito e ip e' fra i suoi indirizzi; "" altrimenti.
func nomeDiPerNome(ctx context.Context, a *Ambito, ip netip.Addr) string {
	v, _ := ctx.Value(perNome{}).(valorePerNome)
	if v.nome == "" || net.ParseIP(v.nome) != nil || !slices.Contains(v.ips, ip.Unmap().WithZone("")) || !a.Ammette(v.nome) {
		return ""
	}
	return v.nome
}

// resolverDiSistema dice se address e' un nameserver di sistema sulla porta
// 53 (nameserverDiSistema).
func resolverDiSistema(address string, ip netip.Addr) bool {
	_, porta, err := net.SplitHostPort(address)
	return err == nil && porta == "53" && slices.Contains(nameserverDiSistema(), ip.Unmap().WithZone(""))
}

// ammesso dice se l'host della connessione, prima della risoluzione, sta
// nell'ambito: per un IP aperto con PerNome, anche il nome; per un
// nameserver di sistema sulla porta 53, sempre. L'indirizzo risolto si
// controlla poi in controlla (un nome ammesso che va su un IP non pubblico
// fuori dalle voci IP si rifiuta li').
func ammesso(ctx context.Context, a *Ambito, address, host string) bool {
	if a.Ammette(host) {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return nomeDiPerNome(ctx, a, ip) != "" || resolverDiSistema(address, ip)
}

// nonPubblico dice se ip non e' un indirizzo pubblico: privato (RFC 1918,
// ULA), loopback, link-local, CGNAT (100.64.0.0/10), 0.0.0.0/8, non
// specificato, multicast o broadcast, anche dietro il prefisso NAT64.
func nonPubblico(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if nat64.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return true
	}
	for _, p := range append(slices.Clip(private), sempre...) {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// erroreNonPubblico e' l'errore di un nome autorizzato che si risolve in un
// indirizzo non pubblico che nessuna voce IP o rete dell'ambito comprende.
func erroreNonPubblico(nome string, ip netip.Addr) error {
	return fmt.Errorf("%w (connessione a %s rifiutata: %s risolve verso un indirizzo privato fuori dagli ambiti: aggiungi l'IP o la rete)", ErrBloccato, ip, tronca(nome, 260))
}

// nameserverDiSistema sono i resolver di /etc/resolv.conf (letto una volta),
// che una connessione sulla porta 53 raggiunge anche con un ambito: li sceglie
// l'operatore, non chi scrive il workflow, e sono gli stessi a cui il
// resolver di sistema chiede ogni nome, senza passare da netguard. Un
// resolver scelto nella config del nodo invece va negli ambiti. Vale anche
// se l'indirizzo e' privato. Limite: l'eccezione vale per qualunque
// connessione sulla porta 53 verso quegli IP, non solo per il client DNS
// (i plugin che interrogano il resolver di sistema passano sia da Net() sia
// da DialContext, e netguard non sa distinguere una query DNS da un altro
// protocollo sulla 53). Variabile per i test.
var nameserverDiSistema = sync.OnceValue(func() []netip.Addr {
	return leggiNameserver("/etc/resolv.conf")
})

// leggiNameserver legge le righe "nameserver IP" di un resolv.conf.
func leggiNameserver(percorso string) []netip.Addr {
	b, err := os.ReadFile(percorso)
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, riga := range strings.Split(string(b), "\n") {
		campi := strings.Fields(riga)
		if len(campi) >= 2 && campi[0] == "nameserver" {
			if ip, err := netip.ParseAddr(campi[1]); err == nil {
				out = append(out, ip.Unmap().WithZone(""))
			}
		}
	}
	return out
}
