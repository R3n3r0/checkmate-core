package main

// Le sonde attive. Ognuna apre un solo socket UDP non connesso su una porta
// effimera, manda la sua richiesta a ogni bersaglio al rate configurato e
// raccoglie le risposte: i dispositivi rispondono spesso da una porta diversa
// da quella interrogata (SSDP, WS-Discovery), e un socket connesso le
// scarterebbe. Si accettano solo datagrammi da indirizzi fra i bersagli.
// Ogni invio passa prima da netguard.Verifica.

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// Porte dei protocolli.
const (
	portaNBNS  = 137
	portaMDNS  = 5353
	portaSSDP  = 1900
	portaWSD   = 3702
	portaLLMNR = 5355
)

// porteSonda sono le porte a cui le sonde scrivono. Variabile per i test,
// che non possono usare le porte vere sul loopback.
var porteSonda = map[string]int{"nbns": portaNBNS, "mdns": portaMDNS, "ssdp": portaSSDP, "wsd": portaWSD}

// Sonda esegue le sonde scelte, una dopo l'altra.
func Sonda(ctx context.Context, o opzioni, sc *Scoperta) {
	if sc.scope == nil {
		sc.prepara()
	}
	if o.sonde["nbns"] {
		giroUDP(ctx, o, sc, "nbns", porteSonda["nbns"], sc.bersagli, pacchettoNBNS, interpretaNBNS)
	}
	if o.sonde["mdns"] {
		giroUDP(ctx, o, sc, "mdns", porteSonda["mdns"], sc.bersagli, pacchettoMDNSServizi, interpretaMDNS)
		// Secondo passo: le istanze dei tipi annunciati, solo da chi ha
		// risposto al primo.
		var conTipi []bersaglio
		for _, b := range sc.bersagli {
			if d := sc.indice[b.ip]; d != nil && len(d.TipiMDNS) > 0 {
				conTipi = append(conTipi, b)
			}
		}
		if len(conTipi) > 0 && ctx.Err() == nil {
			giroUDP(ctx, o, sc, "mdns-istanze", porteSonda["mdns"], conTipi, func(b bersaglio) []byte {
				return pacchettoMDNSIstanze(sc.indice[b.ip].TipiMDNS)
			}, interpretaMDNS)
		}
	}
	if o.sonde["ssdp"] {
		giroUDP(ctx, o, sc, "ssdp", porteSonda["ssdp"], sc.bersagli, pacchettoSSDP, interpretaSSDP)
		if o.descrizione {
			scaricaDescrittori(ctx, o, sc)
		}
	}
	if o.sonde["wsd"] {
		giroUDP(ctx, o, sc, "wsd", porteSonda["wsd"], sc.bersagli, pacchettoWSD, interpretaWSD)
	}
}

// giroUDP manda il pacchetto di una sonda a ogni bersaglio, con i
// ritentativi per chi non risponde, e passa le risposte a interpreta, che
// ritorna true se il datagramma e' una risposta valida del protocollo.
func giroUDP(ctx context.Context, o opzioni, sc *Scoperta, nome string, porta int, bersagli []bersaglio,
	pacchetto func(bersaglio) []byte, interpreta func(*Dispositivo, []byte) bool) {
	c := &Conteggio{}
	sc.Conteggi[nome] = c
	protocollo := strings.TrimSuffix(nome, "-istanze")
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		c.Errore = "socket UDP non aperto: " + err.Error()
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()

	risposto := map[netip.Addr]bool{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, maxDatagramma)
		for {
			n, da, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					return
				}
				continue // ICMP e simili: il socket resta valido
			}
			ip := da.Addr().Unmap()
			if _, ok := sc.scope[ip]; !ok {
				continue
			}
			sc.mu.Lock()
			d := sc.dispositivo(ip)
			if d.risposte[nome] < maxRispostePerIP && interpreta(d, append([]byte(nil), buf[:n]...)) {
				d.risposte[nome]++
				d.Protocolli[protocollo] = true
				c.Risposte++
				risposto[ip] = true
			}
			sc.mu.Unlock()
		}
	}()

	falliti := 0
	for giro := 0; giro <= o.ritentativi && ctx.Err() == nil; giro++ {
		inviati := 0
		for _, b := range bersagli {
			sc.mu.Lock()
			fatto := risposto[b.ip]
			sc.mu.Unlock()
			if fatto {
				continue
			}
			if err := attendi(ctx, o.intervallo); err != nil {
				break
			}
			if err := scriviGuardato(conn, b.ip, porta, pacchetto(b)); err != nil {
				falliti++
				continue
			}
			inviati++
			c.Inviati++
		}
		if inviati == 0 {
			break
		}
		if attendi(ctx, o.timeout) != nil {
			break
		}
	}
	conn.SetReadDeadline(time.Now())
	wg.Wait()
	c.Host = len(risposto)
	if c.Inviati == 0 && falliti > 0 {
		c.Errore = fmt.Sprintf("nessun datagramma inviato (%d invii falliti)", falliti)
	}
}

// scriviGuardato manda un datagramma dopo il controllo di netguard
// sull'indirizzo, che e' gia' un IP: e' lo stesso controllo del Dialer.
func scriviGuardato(conn *net.UDPConn, ip netip.Addr, porta int, b []byte) error {
	if err := netguard.Verifica(ip); err != nil {
		return err
	}
	_, err := conn.WriteToUDPAddrPort(b, netip.AddrPortFrom(ip, uint16(porta)))
	return err
}

func attendi(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func idCasuale(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}
