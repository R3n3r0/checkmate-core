package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

// --- apply ---

// LeggiPiano valida il piano arrivato sulla porta plan: forma, digest e
// coerenza con la config. Ogni campo che finisce in una scrittura viene
// ricontrollato come se arrivasse da fuori.
func LeggiPiano(v any, imp impostazioni) (Piano, error) {
	var p Piano
	b, err := json.Marshal(v)
	if err != nil {
		return p, fmt.Errorf("piano non leggibile")
	}
	if len(b) > maxBytePiano {
		return p, fmt.Errorf("piano troppo grande")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("piano non valido: atteso l'uscita plan di remediation-pr in dry_run")
	}
	if p.Formato != formatoPiano {
		return p, fmt.Errorf("piano di formato %d non supportato (atteso %d)", p.Formato, formatoPiano)
	}
	if p.Digest == "" || calcolaDigest(p) != p.Digest {
		return p, fmt.Errorf("il digest del piano non corrisponde: il piano e' stato cambiato dopo il dry run")
	}
	if p.Provider != imp.Provider || p.BaseURL != imp.base || !strings.EqualFold(p.Repo, imp.Repo) {
		return p, fmt.Errorf("il piano e' per %s %s, la config per %s %s: si apre solo sul repository della config", consegna.Tronca(p.Provider, 20), consegna.Tronca(p.Repo, 80), imp.Provider, imp.Repo)
	}
	if !ramoSicuro(p.RamoBase) || imp.RamoBase != "" && p.RamoBase != imp.RamoBase {
		return p, fmt.Errorf("branch di destinazione del piano non valido o diverso da base_branch")
	}
	if len(p.Items) == 0 || len(p.Items) > maxPRMassimo {
		return p, fmt.Errorf("il piano deve avere da 1 a %d PR", maxPRMassimo)
	}
	visti := map[string]bool{}
	for i, v := range p.Items {
		if err := validaVoce(imp, p.RamoBase, v); err != nil {
			return p, fmt.Errorf("piano, PR %d: %v", i+1, err)
		}
		if visti[v.Ramo] {
			return p, fmt.Errorf("piano, PR %d: branch ripetuto", i+1)
		}
		visti[v.Ramo] = true
	}
	return p, nil
}

func validaVoce(imp impostazioni, base string, v VocePiano) error {
	switch v.Tipo {
	case tipoBump:
		if ecosistemaManifest(v.File) == "" {
			return fmt.Errorf("file %q non e' un manifest supportato", consegna.Tronca(v.File, 80))
		}
	case tipoIaC:
		if !imp.modelli {
			return fmt.Errorf("patch IaC con iac_templates disattivato")
		}
	default:
		return fmt.Errorf("tipo %q non valido", consegna.Tronca(v.Tipo, 30))
	}
	if !percorsoSicuro(v.File) {
		return fmt.Errorf("percorso %q non valido", consegna.Tronca(v.File, 80))
	}
	if len(v.Modifiche) == 0 || len(v.Modifiche) > maxModifiche {
		return fmt.Errorf("da 1 a %d righe da cambiare", maxModifiche)
	}
	ultima := 0
	for _, m := range v.Modifiche {
		if m.Riga <= ultima || len(m.Prima) > maxRiga || len(m.Dopo) > maxRiga || strings.ContainsAny(m.Prima+m.Dopo, "\n\x00") || m.Prima == m.Dopo {
			return fmt.Errorf("righe da cambiare non valide")
		}
		ultima = m.Riga
	}
	if v.ID != idVoce(imp, base, v) {
		return fmt.Errorf("id non corrispondente alle righe")
	}
	nome := v.Pacchetto
	if v.Tipo == tipoIaC {
		nome = v.Modello
	}
	if v.Ramo != ramoVoce(imp, nome, v.ID) || !ramoSicuro(v.Ramo) {
		return fmt.Errorf("branch non derivato dal contenuto o fuori da branch_prefix")
	}
	if strings.TrimSpace(v.Titolo) == "" || len(v.Titolo) > 400 || strings.ContainsAny(v.Titolo, "\r\n\x00") {
		return fmt.Errorf("titolo non valido")
	}
	for _, s := range append(append(append([]string{v.Ecosistema, v.Pacchetto, v.Da, v.A, v.Modello, v.Descrizione}, v.Vulnerabilita...), v.Restano...), v.Check...) {
		if len(s) > maxTestoPiano {
			return fmt.Errorf("campo di testo troppo lungo")
		}
	}
	if len(v.Vulnerabilita)+len(v.Restano)+len(v.Check)+len(v.Finding) > 4*maxFindingPerVoce {
		return fmt.Errorf("troppi riferimenti")
	}
	return nil
}

// applica apre le PR del piano, nell'ordine, al massimo max_prs. Il file
// viene riletto dal branch di destinazione: se una riga non e' piu' quella
// del piano la PR non si apre (il piano va rifatto).
func applica(ctx context.Context, f forgia, imp impostazioni, p Piano) []esitoPR {
	var esiti []esitoPR
	aperte := 0
	for _, v := range p.Items {
		e := esitoPR{ID: v.ID, Branch: v.Ramo, File: v.File, Title: v.Titolo}
		if err := ctx.Err(); err != nil {
			e.Action, e.Reason = azErrore, "interrotto: "+err.Error()
			esiti = append(esiti, e)
			continue
		}
		if aperte >= imp.MaxPR {
			e.Action, e.Reason = azSaltata, fmt.Sprintf("oltre max_prs (%d)", imp.MaxPR)
			esiti = append(esiti, e)
			continue
		}
		esiste, err := f.EsisteRamo(ctx, v.Ramo)
		if err != nil {
			e.Action, e.Reason = azErrore, err.Error()
			esiti = append(esiti, e)
			continue
		}
		if esiste {
			e.Action, e.Reason = azEsiste, "il branch esiste gia'"
			esiti = append(esiti, e)
			continue
		}
		fr, err := f.LeggiFile(ctx, p.RamoBase, v.File)
		if err != nil {
			e.Action, e.Reason = azErrore, err.Error()
			esiti = append(esiti, e)
			continue
		}
		rr := righe(fr.Contenuto)
		cambiato := false
		for _, m := range v.Modifiche {
			if m.Riga > len(rr) || rr[m.Riga-1] != m.Prima {
				cambiato = true
				break
			}
			rr[m.Riga-1] = m.Dopo
		}
		if cambiato {
			e.Action, e.Reason = azSaltata, "il file e' cambiato dopo il piano: rieseguire il dry run"
			esiti = append(esiti, e)
			continue
		}
		n, u, err := f.ApriPR(ctx, RichiestaPR{
			Base: p.RamoBase, Ramo: v.Ramo, Percorso: v.File, Contenuto: unisci(rr), Rif: fr.Rif,
			Messaggio: v.Titolo, Titolo: v.Titolo, Corpo: corpoPR(v), Etichette: imp.Etichette,
		})
		if err != nil {
			e.Action, e.Reason = azErrore, err.Error()
			esiti = append(esiti, e)
			continue
		}
		aperte++
		e.Action, e.Number, e.URL = azAperta, n, u
		esiti = append(esiti, e)
	}
	return esiti
}
