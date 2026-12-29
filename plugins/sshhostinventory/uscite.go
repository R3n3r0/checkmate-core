package main

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

// porteAscolto sono le porte TCP in ascolto fuori dal loopback, ordinate e
// senza doppioni: la stessa forma di open_ports di port-scan, cosi' expect
// le confronta direttamente.
func (inv *Inventario) porteAscolto() []int {
	visti := map[int]bool{}
	out := []int{}
	for _, s := range inv.Ascolto {
		if s.Proto != "tcp" || s.Locale || visti[s.Porta] {
			continue
		}
		visti[s.Porta] = true
		out = append(out, s.Porta)
	}
	sort.Ints(out)
	return out
}

// uscitaPacchetti e' l'inventario nella forma di package-inventory, con
// l'ecosistema OSV su ogni riga. manager c'e' solo quando osv-lookup ne
// ricaverebbe l'ecosistema giusto: per una Ubuntu senza release, "dpkg"
// le farebbe cercare le vulnerabilita' di Debian.
func (inv *Inventario) uscitaPacchetti(host string, nomiOSV string) map[string]any {
	righe := make([]map[string]any, 0, len(inv.Pacchetti))
	visti := map[string]bool{}
	for _, p := range inv.Pacchetti {
		nome, ver := p.Sorgente, p.VersioneSorgente
		if nomiOSV == "binary" {
			nome, ver = p.Nome, p.Versione
		}
		k := nome + "\x00" + ver
		if visti[k] {
			continue
		}
		visti[k] = true
		r := map[string]any{"name": nome, "version": ver, "binary": p.Nome, "arch": p.Arch}
		if inv.Ecosistema != "" {
			r["ecosystem"] = inv.Ecosistema
		}
		righe = append(righe, r)
	}
	out := map[string]any{"asset": host, "packages": righe, "names": nomiOSV, "truncated": inv.PacchettiTroncati}
	if inv.Ecosistema != "" {
		out["ecosystem"] = inv.Ecosistema
	}
	if inv.Ecosistema != "" || (inv.Sistema != nil && (inv.Sistema.ID == "debian" || inv.Sistema.ID == "alpine")) {
		out["manager"] = inv.Gestore
	}
	return out
}

// fatti riassume l'inventario per i nodi a valle. Ogni controllo ha uno
// stato: ok, error (esito incerto), n/a (non si applica a questo host) o
// off (non richiesto).
func (inv *Inventario) fatti(host string, o opzioni) map[string]any {
	stato := func(attivo bool, errore, na string) map[string]any {
		switch {
		case !attivo:
			return map[string]any{"status": "off"}
		case errore != "":
			return map[string]any{"status": "error", "note": errore}
		case na != "":
			return map[string]any{"status": "n/a", "note": na}
		}
		return map[string]any{"status": "ok"}
	}
	out := map[string]any{"host": host, "collected_at": adesso().UTC().Format(time.RFC3339)}
	checks := map[string]any{
		"os":          stato(true, inv.ErroreSistema, ""),
		ctrlPacchetti: stato(o.controlli[ctrlPacchetti], inv.ErrorePacchetti, ""),
		ctrlAscolto:   stato(o.controlli[ctrlAscolto], inv.ErroreAscolto, ""),
		ctrlUpdate:    stato(o.controlli[ctrlUpdate], inv.ErroreAggiornamenti, inv.AggiornamentiNA),
		ctrlRiavvio:   stato(o.controlli[ctrlRiavvio], inv.ErroreRiavvio, inv.RiavvioNA),
		ctrlSSHD:      stato(o.controlli[ctrlSSHD], inv.ErroreSSHD, ""),
		"eol":         stato(!o.cfg.SaltaEOL, inv.ErroreEOL, inv.EOLNA),
	}
	out["checks"] = checks
	if s := inv.Sistema; s != nil {
		os := map[string]any{
			"id": s.ID, "id_like": s.Simili, "version_id": s.Versione, "name": s.Nome, "pretty_name": s.Testo,
			"kernel": s.Kernel, "hostname": s.Hostname, "arch": s.Arch, "family": s.famiglia(),
		}
		if eco := EcosistemaOSV(s); eco != "" {
			os["osv_ecosystem"] = eco
		}
		out["os"] = os
	}
	if e := inv.EOL; e != nil {
		m := map[string]any{"product": e.Slug, "cycle": e.Esito.Ciclo.Nome, "eol": e.Esito.FuoriSupporto, "extended_only": e.Esito.SoloEstesa, "origin": e.Origine}
		if e.Esito.Ciclo.FineSupporto != "" {
			m["eol_from"] = e.Esito.Ciclo.FineSupporto
		}
		out["eol"] = m
	}
	if inv.Pacchetti != nil {
		out["packages"] = map[string]any{"manager": inv.Gestore, "count": len(inv.Pacchetti), "truncated": inv.PacchettiTroncati}
	}
	if inv.Ascolto != nil {
		socket := make([]map[string]any, 0, len(inv.Ascolto))
		for _, s := range inv.Ascolto {
			socket = append(socket, map[string]any{"proto": s.Proto, "address": s.Indirizzo, "port": s.Porta, "loopback": s.Locale})
		}
		out["listening"] = map[string]any{"source": inv.FonteAscolto, "sockets": socket}
	}
	if a := inv.Aggiornamenti; a != nil {
		out["updates"] = map[string]any{"tool": a.Strumento, "total": a.Totale, "security": a.Sicurezza, "examples": a.Esempi}
	}
	if inv.Riavvio != nil {
		out["reboot_required"] = *inv.Riavvio
	}
	if inv.SSHD != nil {
		m := map[string]any{}
		for _, k := range chiaviFattiSSHD {
			if v, ok := inv.SSHD[k]; ok {
				m[k] = v
			}
		}
		out["sshd"] = m
	}
	if len(inv.Avvisi) > 0 {
		out["warnings"] = inv.Avvisi
	}
	return out
}

func joinInt(l []int) string {
	s := make([]string, len(l))
	for i, n := range l {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ",")
}
