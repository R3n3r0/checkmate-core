package main

import (
	"context"
	"errors"
	"fmt"
	"sort"
)

// candidaBump produce le voci di piano che aggiornano un pacchetto nel primo
// manifest dell'ecosistema che lo dichiara. Salta i casi non automatizzabili
// e annota fra gli avvisi i manifest assenti.
func candidaBump(ctx context.Context, imp impostazioni, lf *lettoreFile, pacchetti map[string]*pacchettoVuln, ordinePacch []string, base string, salta func(esitoPR), avvisi *[]string) ([]VocePiano, error) {
	var candidate []VocePiano
	// Bump: il primo manifest dell'ecosistema che dichiara il pacchetto.
	sort.Strings(ordinePacch)
	assenti := map[string]bool{}
	for _, k := range ordinePacch {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p := pacchetti[k]
		bersaglio, risolte, restano := Bersaglio(p.versione, p.correzioni)
		sort.Strings(risolte)
		sort.Strings(restano)
		if bersaglio == "" {
			salta(esitoPR{Title: p.nome + " " + p.versione, Reason: "nessuna versione corretta nello stesso ramo (solo patch e minor): serve un aggiornamento major, a mano"})
			continue
		}
		v, trovato, err := bumpSuManifest(ctx, imp, lf, p, bersaglio, risolte, restano, base, salta, avvisi, assenti)
		if err != nil {
			return nil, err
		}
		if v != nil {
			candidate = append(candidate, *v)
		}
		if !trovato {
			salta(esitoPR{Title: p.nome + " " + p.versione, Reason: "il pacchetto non e' dichiarato nei manifest indicati (dipendenza transitiva o manifest non elencato): si corregge aggiornando chi lo richiede"})
		}
	}
	return candidate, nil
}

// bumpSuManifest cerca il pacchetto nei manifest dell'ecosistema e, al primo
// che lo dichiara, ritorna la voce di bump (o nil se va saltato). trovato
// indica se il pacchetto e' stato trovato in qualche manifest.
func bumpSuManifest(ctx context.Context, imp impostazioni, lf *lettoreFile, p *pacchettoVuln, bersaglio string, risolte, restano []string, base string, salta func(esitoPR), avvisi *[]string, assenti map[string]bool) (*VocePiano, bool, error) {
	for _, man := range imp.Manifest {
		if ecosistemaManifest(man) != p.eco {
			continue
		}
		fr, err := lf.leggi(ctx, man)
		if errors.Is(err, errNonTrovato) {
			if !assenti[man] {
				assenti[man] = true
				*avvisi = append(*avvisi, fmt.Sprintf("manifest %s non presente sul branch %s", man, base))
			}
			continue
		}
		if err != nil {
			return nil, false, err
		}
		b := TrovaDipendenza(p.eco, man, fr.Contenuto, p.nome)
		if !b.Trovato {
			continue
		}
		titolo := fmt.Sprintf("%s %s", p.nome, p.versione)
		if b.Motivo != "" {
			salta(esitoPR{File: man, Title: titolo, Reason: b.Motivo})
			return nil, true, nil
		}
		att, okA := LeggiVersione(b.Attuale)
		dst, _ := LeggiVersione(bersaglio)
		if !okA || Confronta(dst, att) <= 0 {
			salta(esitoPR{File: man, Title: titolo, Reason: fmt.Sprintf("il manifest chiede gia' %s: va rigenerato il lockfile, non il manifest", troncaTesto(b.Attuale, 40))})
			return nil, true, nil
		}
		if !StessoRamo(att, dst) {
			salta(esitoPR{File: man, Title: titolo, Reason: "la correzione e' un aggiornamento major rispetto al manifest: a mano"})
			return nil, true, nil
		}
		mod := ApplicaBump(p.eco, b, bersaglio)
		if len(mod) == 0 || len(mod) > maxModifiche {
			salta(esitoPR{File: man, Title: titolo, Reason: "righe della dipendenza non riconosciute"})
			return nil, true, nil
		}
		v := VocePiano{
			Tipo: tipoBump, File: man, Modifiche: mod, Ecosistema: p.eco, Pacchetto: p.nome,
			Da: b.Attuale, A: bersaglio, Vulnerabilita: risolte, Restano: restano, Finding: p.impronte,
			Titolo: troncaTesto(fmt.Sprintf("checkmate: aggiorna %s a %s (%s)", p.nome, bersaglio, man), 200),
		}
		return &v, true, nil
	}
	return nil, false, nil
}

// candidaIaC produce le voci di piano che applicano un modello revisionato ai
// file IaC, limitando le modifiche alle righe indicate dai finding.
func candidaIaC(ctx context.Context, lf *lettoreFile, iac map[string]*iacVoce, ordineIaC []string, base string, salta func(esitoPR)) ([]VocePiano, error) {
	var candidate []VocePiano
	sort.Strings(ordineIaC)
	for _, k := range ordineIaC {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		iv := iac[k]
		fr, err := lf.leggi(ctx, iv.file)
		if errors.Is(err, errNonTrovato) {
			salta(esitoPR{File: iv.file, Title: iv.modello.Title, Reason: "file non presente sul branch " + base})
			continue
		}
		if err != nil {
			return nil, err
		}
		perRiga := map[int]Modifica{}
		for _, r := range iv.righe {
			if r[0] <= 0 {
				// Senza righe il modello non sa dove applicarsi: non si
				// cambia il file intero.
				continue
			}
			for _, m := range iv.modello.Applica(iv.file, fr.Contenuto, r[0], max(r[1], r[0])) {
				perRiga[m.Riga] = m
			}
		}
		if len(perRiga) == 0 {
			salta(esitoPR{File: iv.file, Title: iv.modello.Title, Reason: "la riga indicata dal finding non ha la forma del modello (attributo assente o scritto diversamente): correzione manuale"})
			continue
		}
		if len(perRiga) > maxModifiche {
			salta(esitoPR{File: iv.file, Title: iv.modello.Title, Reason: fmt.Sprintf("piu' di %d righe da cambiare: correzione manuale", maxModifiche)})
			continue
		}
		var mod []Modifica
		for _, m := range perRiga {
			mod = append(mod, m)
		}
		sort.Slice(mod, func(i, j int) bool { return mod[i].Riga < mod[j].Riga })
		sort.Strings(iv.check)
		candidate = append(candidate, VocePiano{
			Tipo: tipoIaC, File: iv.file, Modifiche: mod, Modello: iv.modello.ID, Check: iv.check,
			Descrizione: iv.modello.Description, Finding: iv.impronte,
			Titolo: troncaTesto(fmt.Sprintf("checkmate: %s (%s)", iv.modello.Title, iv.file), 200),
		})
	}
	return candidate, nil
}
