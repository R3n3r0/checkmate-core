package main

import (
	"context"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

// pianifica calcola il piano dai finding: legge i manifest e i file IaC dal
// branch di destinazione, non scrive nulla.
func pianifica(ctx context.Context, f forgia, imp impostazioni, voci []consegna.Voce) (*Piano, []esitoPR, []string, error) {
	var saltate []esitoPR
	salta := func(e esitoPR) {
		e.Action = azSaltata
		saltate = append(saltate, e)
	}

	modelli, err := CaricaModelli()
	if err != nil {
		return nil, nil, nil, err
	}
	pacchetti, ordinePacch, iac, ordineIaC, conteggi := raccogliFinding(imp, voci, modelli)
	avvisi := avvisiScarti(imp, conteggi)

	piano := &Piano{Formato: formatoPiano, Provider: imp.Provider, BaseURL: imp.base, Repo: imp.Repo}
	if len(ordinePacch) == 0 && len(ordineIaC) == 0 {
		return piano, nil, avvisi, nil
	}
	base := imp.RamoBase
	if base == "" {
		if base, err = f.RamoDefault(ctx); err != nil {
			return nil, nil, nil, err
		}
	}
	piano.RamoBase = base
	lf := &lettoreFile{f: f, ramo: base, cache: map[string]*FileRemoto{}, assen: map[string]bool{}}

	var candidate []VocePiano
	cb, err := candidaBump(ctx, imp, lf, pacchetti, ordinePacch, base, salta, &avvisi)
	if err != nil {
		return nil, nil, nil, err
	}
	candidate = append(candidate, cb...)
	ci, err := candidaIaC(ctx, lf, iac, ordineIaC, base, salta)
	if err != nil {
		return nil, nil, nil, err
	}
	candidate = append(candidate, ci...)

	esiti, err := componiPiano(ctx, f, imp, base, piano, candidate, salta)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(saltate) > maxRigheEsiti {
		avvisi = append(avvisi, fmt.Sprintf("%d correzioni saltate, elencate le prime %d", len(saltate), maxRigheEsiti))
		saltate = saltate[:maxRigheEsiti]
	}
	esiti = append(esiti, saltate...)
	if len(piano.Items) > 0 {
		piano.Digest = calcolaDigest(*piano)
	}
	return piano, esiti, avvisi, nil
}

// componiPiano trasforma le voci candidate in piano definitivo: valida le
// modifiche, assegna id e ramo, rispetta max_prs e salta i branch gia'
// esistenti. Produce gli esiti nello stesso ordine delle candidate.
func componiPiano(ctx context.Context, f forgia, imp impostazioni, base string, piano *Piano, candidate []VocePiano, salta func(esitoPR)) ([]esitoPR, error) {
	var esiti []esitoPR
	for i := range candidate {
		v := &candidate[i]
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for j := range v.Modifiche {
			m := &v.Modifiche[j]
			if len(m.Prima) > maxRiga || len(m.Dopo) > maxRiga || strings.ContainsAny(m.Prima+m.Dopo, "\n\x00") {
				v.Modifiche = nil
				break
			}
		}
		if len(v.Modifiche) == 0 {
			salta(esitoPR{File: v.File, Title: v.Titolo, Reason: "righe troppo lunghe o non valide"})
			continue
		}
		v.ID = idVoce(imp, base, *v)
		nome := v.Pacchetto
		if v.Tipo == tipoIaC {
			nome = v.Modello
		}
		v.Ramo = ramoVoce(imp, nome, v.ID)
		if !ramoSicuro(v.Ramo) {
			salta(esitoPR{File: v.File, Title: v.Titolo, Reason: "nome del branch non valido"})
			continue
		}
		if len(piano.Items) >= imp.MaxPR {
			salta(esitoPR{ID: v.ID, Branch: v.Ramo, File: v.File, Title: v.Titolo, Reason: fmt.Sprintf("oltre max_prs (%d)", imp.MaxPR)})
			continue
		}
		esiste, err := f.EsisteRamo(ctx, v.Ramo)
		if err != nil {
			return nil, err
		}
		if esiste {
			esiti = append(esiti, esitoPR{Action: azEsiste, ID: v.ID, Branch: v.Ramo, File: v.File, Title: v.Titolo, Reason: "il branch esiste gia': la PR e' gia' stata proposta"})
			continue
		}
		piano.Items = append(piano.Items, *v)
		piano.Riepilogo = append(piano.Riepilogo, troncaTesto(riepilogo(*v), maxRiepilogo))
		esiti = append(esiti, esitoPR{Action: azPianificata, ID: v.ID, Branch: v.Ramo, File: v.File, Title: v.Titolo})
	}
	return esiti, nil
}
