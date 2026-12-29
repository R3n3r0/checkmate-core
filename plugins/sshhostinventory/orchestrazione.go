package main

import (
	"context"
	"strconv"
	"strings"
)

// Inventaria si connette ed esegue i controlli attivi.
func Inventaria(ctx context.Context, host string, o opzioni) (*Inventario, error) {
	client, chiudi, err := Connetti(ctx, host, o)
	if err != nil {
		return nil, err
	}
	defer chiudi()
	return Raccogli(ctx, sessioneSSH{client: client, timeout: o.timeoutCmd}, o), nil
}

// famiglia riconduce la distribuzione a uno dei gruppi che condividono il
// gestore di pacchetti.
func (s *Sistema) famiglia() string {
	for _, id := range append([]string{s.ID}, s.Simili...) {
		switch id {
		case "debian", "ubuntu":
			return "debian"
		case "rhel", "fedora", "centos":
			return "rhel"
		case "suse", "sles", "opensuse":
			return "suse"
		case "alpine":
			return "alpine"
		}
	}
	return ""
}

// Raccogli esegue i comandi con un esecutore gia' autenticato.
func Raccogli(ctx context.Context, ex esecutore, o opzioni) *Inventario {
	inv := &Inventario{}

	// Release: serve a tutto il resto.
	e, err := ex.Esegui(ctx, cmdOSRelease, maxUscita)
	if err == nil && e.Stato != 0 {
		e, err = ex.Esegui(ctx, cmdOSReleaseAlt, maxUscita)
	}
	switch {
	case err != nil:
		inv.ErroreSistema = "os-release: " + err.Error()
	case e.Stato != 0:
		inv.ErroreSistema = "os-release non leggibile (exit " + strconv.Itoa(e.Stato) + ")"
	default:
		inv.Sistema = ParseOSRelease(e.Uscita)
		if inv.Sistema.ID == "" {
			inv.ErroreSistema = "os-release senza ID"
			inv.Sistema = nil
		}
	}
	if inv.Sistema != nil {
		if e, err := ex.Esegui(ctx, cmdUname, maxUscita); err == nil && e.Stato == 0 {
			if f := strings.Fields(pulisci(string(e.Uscita))); len(f) >= 4 {
				inv.Sistema.Hostname, inv.Sistema.Kernel, inv.Sistema.Arch = f[1], f[2], f[len(f)-1]
			}
		}
	}
	fam := ""
	if inv.Sistema != nil {
		fam = inv.Sistema.famiglia()
	}

	if o.controlli[ctrlPacchetti] {
		raccogliPacchetti(ctx, ex, inv, fam, o)
	}
	if o.controlli[ctrlAscolto] {
		raccogliAscolto(ctx, ex, inv)
	}
	if o.controlli[ctrlUpdate] {
		raccogliAggiornamenti(ctx, ex, inv, fam)
	}
	if o.controlli[ctrlRiavvio] {
		raccogliRiavvio(ctx, ex, inv, fam)
	}
	if o.controlli[ctrlSSHD] {
		e, err := ex.Esegui(ctx, cmdSSHD, maxUscita)
		switch {
		case err != nil:
			inv.ErroreSSHD = "sshd -T: " + err.Error()
		case e.Stato != 0:
			inv.ErroreSSHD = "sudo -n sshd -T non riuscito (exit " + strconv.Itoa(e.Stato) + "): serve una regola sudoers NOPASSWD per il solo sshd -T"
		default:
			inv.SSHD = ParseSSHD(e.Uscita)
			if len(inv.SSHD) == 0 {
				inv.SSHD, inv.ErroreSSHD = nil, "sshd -T senza uscita"
			}
		}
	}
	return inv
}
