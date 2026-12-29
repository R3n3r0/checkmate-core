//go:build linux

package pluginhost

import (
	"fmt"
	"net"
	"strconv"
)

// configuraProxy è il setup della modalità NetnsProxy: lo up e forwarder DNS su
// 127.0.0.1:53, in una sola finestra di setns. Nessuna rotta verso l'esterno.
func (h *netnsHandle) configuraProxy(pid int) error {
	var dnsConn *net.UDPConn
	err := conNetns(pid, func() error {
		if err := portaLoUp(); err != nil {
			return fmt.Errorf("lo up: %w", err)
		}
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
		if err != nil {
			return fmt.Errorf("bind del forwarder DNS su 127.0.0.1:53: %w", err)
		}
		dnsConn = c
		return nil
	})
	if err != nil {
		return err
	}
	h.dns = avviaDNSForwarder(dnsConn, nil)
	return nil
}

// configuraAmbito è il setup della modalità NetnsAmbito: coppia veth verso il
// netns del container, NAT/masquerade lato container, lo up e forwarder DNS
// filtrante nel netns, poi il ruleset nft di base (default-deny, set vuoti). Le
// regole dell'ambito vero e proprio si applicano per esecuzione (applicaAmbito).
func (h *netnsHandle) configuraAmbito(pid int) error {
	// 1. Coppia veth nel netns del container; un capo si sposta nel netns del
	//    plugin (identificato dal pid: il netns è anonimo, non ha nome).
	if err := h.ip("link", "add", h.vethHost, "type", "veth", "peer", "name", h.vethPlug); err != nil {
		return fmt.Errorf("creazione della coppia veth: %w", err)
	}
	if err := h.ip("link", "set", h.vethPlug, "netns", strconv.Itoa(pid)); err != nil {
		return fmt.Errorf("spostamento del veth nel netns del plugin: %w", err)
	}

	// 2. Lato container: indirizzo del gateway, su, inoltro IP e masquerade del
	//    traffico della sottorete verso l'uscita reale.
	if err := h.ip("addr", "add", h.gw.String()+"/30", "dev", h.vethHost); err != nil {
		return fmt.Errorf("indirizzo del gateway sul veth: %w", err)
	}
	if err := h.ip("link", "set", h.vethHost, "up"); err != nil {
		return fmt.Errorf("attivazione del veth lato container: %w", err)
	}
	abilitaInoltroIP()
	if err := h.applicaNftHost(masqueradeNft(h.nat, h.sub)); err != nil {
		return fmt.Errorf("nft masquerade lato container: %w", err)
	}

	// 3. Lato plugin (dentro il netns del processo): lo up, indirizzo, su,
	//    rotta di default verso il gateway. lo up via netlink diretto; il resto
	//    via ip in nsenter.
	if err := conNetns(pid, portaLoUp); err != nil {
		return fmt.Errorf("lo up nel netns del plugin: %w", err)
	}
	if err := h.ipNetns(pid, "addr", "add", h.plug.String()+"/30", "dev", h.vethPlug); err != nil {
		return fmt.Errorf("indirizzo del plugin sul veth: %w", err)
	}
	if err := h.ipNetns(pid, "link", "set", h.vethPlug, "up"); err != nil {
		return fmt.Errorf("attivazione del veth lato plugin: %w", err)
	}
	if err := h.ipNetns(pid, "route", "add", "default", "via", h.gw.String()); err != nil {
		return fmt.Errorf("rotta di default nel netns del plugin: %w", err)
	}

	// 4. Forwarder DNS su 127.0.0.1:53 nel netns, filtrante per ambito.
	var dnsConn *net.UDPConn
	if err := conNetns(pid, func() error {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
		if err != nil {
			return fmt.Errorf("bind del forwarder DNS su 127.0.0.1:53: %w", err)
		}
		dnsConn = c
		return nil
	}); err != nil {
		return err
	}
	h.dns = avviaDNSForwarder(dnsConn, h)

	// 5. Ruleset di base: default-deny in uscita, set vuoti. Senza ambito il
	//    plugin non raggiunge nulla finché applicaAmbito non lo configura per
	//    l'esecuzione; è la postura prudente nella finestra prima dell'Execute.
	if err := h.applicaRulesetNetns(pid, generaRulesetNft(h.tabella, true, RegoleNft{})); err != nil {
		return fmt.Errorf("ruleset nft di base nel netns del plugin: %w", err)
	}
	return nil
}
