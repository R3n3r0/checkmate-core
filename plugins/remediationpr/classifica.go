package main

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

// conteggiScartati tiene i finding ignorati per categoria durante la raccolta.
type conteggiScartati struct {
	altriAsset, sotto, senzaModello, senzaFix, altriKind int
}

// raccogliFinding scorre i finding e li raggruppa in pacchetti vulnerabili e
// voci IaC, mantenendo l'ordine di prima comparsa e contando gli scarti.
func raccogliFinding(imp impostazioni, voci []consegna.Voce, modelli map[string]*Modello) (map[string]*pacchettoVuln, []string, map[string]*iacVoce, []string, conteggiScartati) {
	pacchetti := map[string]*pacchettoVuln{}
	var ordinePacch []string
	iac := map[string]*iacVoce{}
	var ordineIaC []string
	var c conteggiScartati
	for _, v := range voci {
		if v.Risolta() {
			continue
		}
		if v.Kind != kindPacchetto && v.Kind != kindMisconfigI {
			c.altriKind++
			continue
		}
		if v.Severity.Rank() < imp.soglia.Rank() {
			c.sotto++
			continue
		}
		if imp.Asset != "" && !assetAmmesso(imp, v.Asset) || imp.Asset == "" && !assetDelRepo(imp, v.Asset) {
			c.altriAsset++
			continue
		}
		ev := v.Evidence
		if ev == nil {
			ev = map[string]any{}
		}
		switch v.Kind {
		case kindPacchetto:
			raccogliPacchetto(v, ev, pacchetti, &ordinePacch, &c)
		case kindMisconfigI:
			raccogliIaC(v, ev, imp, modelli, iac, &ordineIaC, &c)
		}
	}
	return pacchetti, ordinePacch, iac, ordineIaC, c
}

// raccogliPacchetto aggrega un finding package-vuln sul pacchetto a cui
// appartiene.
func raccogliPacchetto(v consegna.Voce, ev map[string]any, pacchetti map[string]*pacchettoVuln, ordinePacch *[]string, c *conteggiScartati) {
	eco, nome, ver := stringaEv(ev, "ecosystem"), stringaEv(ev, "package"), stringaEv(ev, "version")
	fix := listaEv(ev, "fixed")
	if eco == "" || nome == "" || ver == "" || len(nome) > maxNomePacch {
		return
	}
	if len(fix) == 0 {
		c.senzaFix++
		return
	}
	id := v.Key
	if i := strings.LastIndex(id, "/"); i >= 0 {
		id = id[i+1:]
	}
	k := eco + "\x00" + nome + "\x00" + ver
	p := pacchetti[k]
	if p == nil {
		if len(pacchetti) >= maxFindingVisti {
			return
		}
		p = &pacchettoVuln{eco: eco, nome: nome, versione: ver, correzioni: map[string][]string{}}
		pacchetti[k] = p
		*ordinePacch = append(*ordinePacch, k)
	}
	p.correzioni[id] = append(p.correzioni[id], fix...)
	if len(p.impronte) < maxFindingPerVoce {
		p.impronte = append(p.impronte, v.Impronta)
	}
}

// raccogliIaC aggrega un finding iac-misconfig sul file e sul modello che lo
// corregge.
func raccogliIaC(v consegna.Voce, ev map[string]any, imp impostazioni, modelli map[string]*Modello, iac map[string]*iacVoce, ordineIaC *[]string, c *conteggiScartati) {
	if !imp.modelli {
		return
	}
	check := stringaEv(ev, "check_id")
	m := modelli[CanonicoCheck(check)]
	if m == nil {
		if alt := stringaEv(ev, "avd_id"); alt != "" {
			m = modelli[CanonicoCheck(alt)]
		}
	}
	file := strings.TrimPrefix(stringaEv(ev, "file"), "./")
	if m == nil || !percorsoSicuro(file) {
		c.senzaModello++
		return
	}
	k := file + "\x00" + m.ID
	iv := iac[k]
	if iv == nil {
		iv = &iacVoce{file: file, modello: m}
		iac[k] = iv
		*ordineIaC = append(*ordineIaC, k)
	}
	iv.righe = append(iv.righe, [2]int{intEv(ev, "start_line"), intEv(ev, "end_line")})
	if !contiene(iv.check, check) {
		iv.check = append(iv.check, check)
	}
	if len(iv.impronte) < maxFindingPerVoce {
		iv.impronte = append(iv.impronte, v.Impronta)
	}
}

// avvisiScarti compone i messaggi informativi sui finding ignorati.
func avvisiScarti(imp impostazioni, c conteggiScartati) []string {
	var avvisi []string
	if c.altriAsset > 0 {
		if imp.Asset == "" {
			avvisi = append(avvisi, fmt.Sprintf("%d finding di altri asset ignorati: senza asset in config valgono solo quelli del repository %s", c.altriAsset, imp.Repo))
		} else {
			avvisi = append(avvisi, fmt.Sprintf("%d finding fuori dal glob asset ignorati", c.altriAsset))
		}
	}
	if c.sotto > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d finding sotto min_severity ignorati", c.sotto))
	}
	if c.senzaFix > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d vulnerabilita' senza una versione corretta nota: nessun bump possibile", c.senzaFix))
	}
	if c.senzaModello > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d configurazioni errate senza un modello revisionato: la correzione resta manuale", c.senzaModello))
	}
	if c.altriKind > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d finding di altri kind ignorati (solo package-vuln e iac-misconfig)", c.altriKind))
	}
	return avvisi
}
