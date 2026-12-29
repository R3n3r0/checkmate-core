package netguard

// Gli ambiti autorizzati di un'esecuzione (docs/DESIGN-POLICY.md §6, passo
// 6b). Il controllo preventivo della policy guarda i bersagli dichiarati
// nella config e negli ingressi; un plugin che segue un redirect, un link o
// un host scoperto durante la scansione si collega dove vuole. Con un team
// in modalita' "applica" l'host passa al plugin, per quella sola
// esecuzione, le voci delle regole consenti del team (Input.NetScope), e
// netguard rifiuta ogni connessione verso un host che non ci sta.
//
// Il confronto e' quello della policy, con le stesse voci lette allo stesso
// modo (policy.ParseModello con policy.OpzioniPerimetro): un nome si
// confronta come nome prima della risoluzione (esatto, o *.dominio, che non
// comprende il dominio stesso), un IP letterale con gli indirizzi e le reti
// dell'ambito, un IPv4-mapped come IPv4. Un nome autorizzato puo' andare su
// qualunque IP pubblico; su un IP non pubblico (privato, loopback,
// link-local, CGNAT, ULA) solo se l'IP sta anche in una voce IP o rete
// dell'ambito: altrimenti un nome che risolve verso la rete interna (un
// record DNS di chi controlla il dominio, o un resolver scelto nella config)
// diventa movimento laterale. Le regole di sempre restano (Verifica,
// NETGUARD_BLOCK_PRIVATE): l'ambito restringe, non apre.
//
// L'ambito del processo lo imposta l'SDK (plugincontract/serve, UsaAmbito)
// per la durata di ogni Execute: un processo isolato serve una richiesta
// alla volta, quindi una variabile del processo e' per esecuzione. Il proxy
// netguard dell'esecuzione ne riceve uno suo (OpzioniProxy.Ambito), perche'
// vive nel processo dell'host. Senza ambito tutto resta come prima.
//
// In modalita' "registra" l'ambito non blocca: una connessione fuori si
// scrive nel log (una volta per host) e parte. Serve a vedere, prima di
// passare ad "applica", a quali host si collegano davvero i plugin del team
// (le API fisse comprese, che vanno aggiunte agli ambiti).

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"go-va-continous-scanner/services/policy"
)

// Modalita' di un ambito: le stesse di policy.Modalita.
const (
	// AmbitoApplica rifiuta le connessioni fuori dall'ambito.
	AmbitoApplica = string(policy.ModalitaApplica)
	// AmbitoRegistra le lascia passare e le scrive nel log.
	AmbitoRegistra = string(policy.ModalitaRegistra)
)

// maxSegnalati e' quanti host diversi un ambito scrive nel log: uno scanner
// che bussa a mille host fuori non deve riempire il log dell'host.
const maxSegnalati = 100

// Ambito e' l'insieme degli host autorizzati di un'esecuzione. Lo zero non
// serve: si costruisce con NuovoAmbito. Un *Ambito nil vuol dire nessun
// ambito, cioe' il comportamento di sempre.
type Ambito struct {
	modelli  []policy.Modello
	voci     []string
	scartate []string
	registra bool

	mu        sync.Mutex
	segnalati map[string]struct{}
}

// NuovoAmbito legge le voci di un ambito. modalita e' AmbitoRegistra o
// AmbitoApplica; ogni altro valore vale AmbitoApplica, la scelta prudente.
// Una voce che non si legge si salta (Scartate): un ambito in meno
// restringe. Senza voci l'ambito non ammette nessun host.
func NuovoAmbito(voci []string, modalita string) *Ambito {
	a := &Ambito{registra: strings.TrimSpace(modalita) == AmbitoRegistra, segnalati: map[string]struct{}{}}
	visti := map[string]bool{}
	for _, v := range voci {
		m, err := policy.ParseModello(v, policy.OpzioniPerimetro)
		if err != nil {
			a.scartate = append(a.scartate, v)
			continue
		}
		if s := m.String(); !visti[s] {
			visti[s] = true
			a.modelli = append(a.modelli, m)
			a.voci = append(a.voci, s)
		}
	}
	return a
}

// Registra dice se l'ambito e' in modalita' "registra".
func (a *Ambito) Registra() bool { return a != nil && a.registra }

// Voci sono le voci lette, normalizzate (policy.Modello.String).
func (a *Ambito) Voci() []string {
	if a == nil {
		return nil
	}
	return append([]string(nil), a.voci...)
}

// Scartate sono le voci che non si sono lette.
func (a *Ambito) Scartate() []string {
	if a == nil {
		return nil
	}
	return append([]string(nil), a.scartate...)
}

// Ammette dice se l'host sta nell'ambito: host e' un nome o un IP
// letterale, anche come host:porta, [v6]:porta o con il punto finale. Un
// ambito nil ammette tutto.
func (a *Ambito) Ammette(host string) bool {
	if a == nil {
		return true
	}
	h := hostDellIndirizzo(host)
	if h == "" {
		return false
	}
	for _, m := range a.modelli {
		if m.Corrisponde(h) {
			return true
		}
	}
	return false
}

// Verifica ritorna un errore che avvolge ErrBloccato se l'host non sta
// nell'ambito e l'ambito e' in "applica". In "registra" ritorna nil. Non
// scrive nel log: lo fa chi apre la connessione.
func (a *Ambito) Verifica(host string) error {
	if a.Ammette(host) || a.registra {
		return nil
	}
	return erroreFuori(hostDellIndirizzo(host))
}

// erroreFuori e' l'errore di una connessione fuori dall'ambito.
func erroreFuori(host string) error {
	if host == "" {
		host = "(host vuoto)"
	}
	return fmt.Errorf("%w (connessione a %s rifiutata: fuori dagli ambiti autorizzati)", ErrBloccato, tronca(host, 260))
}

// primaVolta dice se l'host non e' ancora stato segnalato, e lo segna.
// Oltre maxSegnalati host non segnala piu' nulla.
func (a *Ambito) primaVolta(host string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.segnalati[host]; ok || len(a.segnalati) >= maxSegnalati {
		return false
	}
	a.segnalati[host] = struct{}{}
	return true
}

// segnalaNelLog scrive su stderr (che l'host inoltra al suo log) la prima
// connessione fuori dall'ambito verso ogni host.
func (a *Ambito) segnalaNelLog(host string, passata bool) {
	if !a.primaVolta(host) {
		return
	}
	if passata {
		fmt.Fprintf(os.Stderr, "netguard: solo registra: connessione a %s fuori dagli ambiti autorizzati, lasciata passare\n", tronca(host, 260))
		return
	}
	fmt.Fprintf(os.Stderr, "netguard: connessione a %s rifiutata: fuori dagli ambiti autorizzati\n", tronca(host, 260))
}

// hostDellIndirizzo riduce un indirizzo di connessione all'host da
// confrontare: senza porta, parentesi e punto finale, in minuscolo; un IP
// senza zona e senza prefisso IPv4-mapped.
func hostDellIndirizzo(addr string) string {
	h := strings.TrimSpace(addr)
	if sh, _, err := net.SplitHostPort(h); err == nil {
		h = sh
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().WithZone("").String()
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}
