//go:build linux

package pluginhost

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// vaiAvanti scrive il byte di via libera sulla pipe.
func (h *netnsHandle) vaiAvanti() error {
	if h.writeHost == nil {
		return errors.New("pipe di sincronizzazione assente")
	}
	_, err := h.writeHost.Write([]byte{'G'})
	return err
}

// abort annulla la preparazione: chiude la pipe senza via libera, così il
// trampolino vede EOF e termina non-zero.
func (h *netnsHandle) abort() {
	if h != nil && h.writeHost != nil {
		_ = h.writeHost.Close()
		h.writeHost = nil
	}
}

// teardown libera le risorse host-side. Idempotente. Il netns, lo e i socket
// legati al processo spariscono da soli alla morte del figlio (netns anonimo);
// qui si fermano le goroutine e si chiudono i capi di pipe e il forwarder.
func (h *netnsHandle) teardown() {
	if h == nil {
		return
	}
	h.once.Do(func() {
		if h.writeHost != nil {
			_ = h.writeHost.Close()
			h.writeHost = nil
		}
		if h.readChild != nil {
			_ = h.readChild.Close()
			h.readChild = nil
		}
		if h.dns != nil {
			h.dns.chiudi()
		}
		// Modalità ambito: il netns anonimo, il capo veth del plugin e le regole
		// nft nel netns spariscono con il processo (auto-GC). Restano da rimuovere
		// le risorse che vivono nel netns del container: il capo veth lato host
		// (la cui cancellazione elimina anche il peer) e la tabella nft del NAT.
		// Best-effort e idempotente: un residuo non deve bloccare il kill.
		if h.mode == NetnsAmbito {
			if h.vethHost != "" {
				_ = h.ip("link", "del", h.vethHost)
			}
			if h.nat != "" {
				_ = h.applicaNftHost(fmt.Sprintf("table ip %s\ndelete table ip %s\n", h.nat, h.nat))
			}
		}
	})
}

// apriListener apre un listener TCP dentro il netns del plugin, per il proxy
// netguard dell'esecuzione (OpzioniProxy.Listener). Il proxy accetta da qui
// (socket legato al netns del plugin, su 127.0.0.1 coperto dalle regole del
// loopback) ma dialoga verso l'esterno dal netns dell'host. Vale in entrambe le
// modalità con netns:
//
//   - NetnsProxy (plugin non-raw): è l'UNICA uscita del netns (loopback-only);
//   - NetnsAmbito (scanner raw con anche NetguardProxy, es. nuclei-scan): gli
//     strumenti HTTP del plugin escono via proxy (controllato da netguard),
//     mentre il traffico raw/diretto resta confinato dalle regole nft
//     dell'ambito. Senza questo, il proxy ascolterebbe sull'host, irraggiungibile
//     dal netns isolato del plugin.
//
// (nil, nil) senza netns. NOTA: il listener è legato al pid del processo vivo al
// momento della chiamata; un riavvio nella finestra (coperta dalla
// serializzazione delle chiamate sul runner) lo renderebbe legato a un netns
// morto: da irrobustire nel passo testato in Docker.
func (h *netnsHandle) apriListener() (net.Listener, error) {
	if h == nil || (h.mode != NetnsProxy && h.mode != NetnsAmbito) || h.pid == 0 {
		return nil, nil
	}
	var ln net.Listener
	err := conNetns(h.pid, func() error {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		ln = l
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("apertura del listener nel netns del plugin: %w", err)
	}
	return ln, nil
}

// conNetns esegue fn dentro il netns del processo pid, su un thread dedicato e
// bloccato (LockOSThread), e torna sempre nel netns dell'host. Se non riesce a
// tornare, NON sblocca il thread e lascia terminare la goroutine: il runtime
// distrugge quel thread invece di rimetterlo in circolo nel netns sbagliato.
func conNetns(pid int, fn func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		self, err := unix.Open("/proc/self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			done <- fmt.Errorf("apertura del netns corrente: %w", err)
			return
		}
		defer unix.Close(self)
		target, err := unix.Open(fmt.Sprintf("/proc/%d/ns/net", pid), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			done <- fmt.Errorf("apertura del netns del plugin (pid %d): %w", pid, err)
			return
		}
		defer unix.Close(target)
		if err := unix.Setns(target, unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			done <- fmt.Errorf("setns nel netns del plugin: %w", err)
			return
		}
		ferr := fn()
		if err := unix.Setns(self, unix.CLONE_NEWNET); err != nil {
			// Thread compromesso: non sbloccare, la goroutine termina e il
			// runtime lo elimina.
			done <- fmt.Errorf("ritorno al netns dell'host fallito: %w", err)
			return
		}
		runtime.UnlockOSThread()
		done <- ferr
	}()
	return <-done
}

// portaLoUp porta su l'interfaccia di loopback del netns corrente (serve
// CAP_NET_ADMIN). Va chiamata dentro conNetns. Una lo già su è un no-op.
func portaLoUp() error {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return fmt.Errorf("interfaccia lo: %w", err)
	}
	if lo.Flags&net.FlagUp != 0 {
		return nil
	}
	return setLinkUp(lo.Index)
}

// setLinkUp alza il flag IFF_UP di un'interfaccia via netlink (RTM_NEWLINK).
func setLinkUp(index int) error {
	s, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("socket netlink: %w", err)
	}
	defer unix.Close(s)
	lsa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Bind(s, lsa); err != nil {
		return fmt.Errorf("bind netlink: %w", err)
	}

	const iffUp = 0x1 // IFF_UP
	// nlmsghdr (16 byte) + ifinfomsg (16 byte).
	req := make([]byte, 32)
	be := binary.NativeEndian
	be.PutUint32(req[0:], 32)                                        // nlmsg_len
	be.PutUint16(req[4:], uint16(unix.RTM_NEWLINK))                  // nlmsg_type
	be.PutUint16(req[6:], uint16(unix.NLM_F_REQUEST|unix.NLM_F_ACK)) // nlmsg_flags
	be.PutUint32(req[8:], 1)                                         // nlmsg_seq
	be.PutUint32(req[12:], 0)                                        // nlmsg_pid
	req[16] = unix.AF_UNSPEC                                         // ifi_family
	be.PutUint16(req[18:], 0)                                        // ifi_type
	be.PutUint32(req[20:], uint32(int32(index)))                     // ifi_index
	be.PutUint32(req[24:], iffUp)                                    // ifi_flags
	be.PutUint32(req[28:], iffUp)                                    // ifi_change
	if err := unix.Sendto(s, req, 0, lsa); err != nil {
		return fmt.Errorf("invio netlink: %w", err)
	}
	resp := make([]byte, 4096)
	n, _, err := unix.Recvfrom(s, resp, 0)
	if err != nil {
		return fmt.Errorf("risposta netlink: %w", err)
	}
	// Risposta NLMSG_ERROR: errore a offset 16 (0 = ack positivo).
	if n >= 20 && binary.NativeEndian.Uint16(resp[4:]) == unix.NLMSG_ERROR {
		if e := int32(binary.NativeEndian.Uint32(resp[16:])); e != 0 {
			return fmt.Errorf("RTM_NEWLINK: %w", syscall.Errno(-e))
		}
	}
	return nil
}
