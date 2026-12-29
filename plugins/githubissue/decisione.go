package main

import (
	"context"
	"fmt"

	"go-va-continous-scanner/plugins/consegna"
)

func decidi(ctx context.Context, g *client, imp impostazioni, v consegna.Voce, esistenti []issue, scritture *int) esitoIssue {
	var aperto, chiuso *issue
	for i := range esistenti {
		e := &esistenti[i]
		if e.chiuso {
			if chiuso == nil {
				chiuso = e
			}
		} else if aperto == nil {
			aperto = e
		}
	}
	limite := func() bool { return *scritture >= imp.MaxIssue }
	saltaLimite := func(n int) esitoIssue {
		return nuovoEsito(v, azSaltato, n, fmt.Sprintf("max_issues (%d) raggiunto", imp.MaxIssue))
	}

	if aperto == nil && chiuso != nil && imp.SeChiuso != "create" {
		e := nuovoEsito(v, azSaltato, chiuso.numero, "issue gia' chiuso (on_closed=skip)")
		e.URL = chiuso.url
		if imp.SeChiuso == "skip" {
			return e
		}
		if limite() {
			return saltaLimite(chiuso.numero)
		}
		*scritture++
		e.Reason = ""
		if imp.DryRun {
			e.Action = azSarebbeRiap
			return e
		}
		if err := g.riapri(ctx, *chiuso, v); err != nil {
			e.Action, e.Reason = azErrore, err.Error()
			return e
		}
		e.Action = azRiaperto
		return e
	}
	if aperto == nil {
		if limite() {
			return saltaLimite(0)
		}
		*scritture++
		if imp.DryRun {
			return nuovoEsito(v, azSarebbeCreato, 0, "")
		}
		n, url, motivo, err := g.crea(ctx, v)
		if err != nil {
			return nuovoEsito(v, azErrore, 0, err.Error())
		}
		e := nuovoEsito(v, azCreato, n, motivo)
		e.URL = url
		return e
	}

	e := nuovoEsito(v, azInvariato, aperto.numero, "")
	e.URL = aperto.url
	cambiato, prima := aperto.cambiato(v, imp.SuTitolo)
	if !cambiato {
		return e
	}
	if imp.SeEsiste == "skip" {
		e.Action, e.Reason = azSaltato, "finding cambiato (on_existing=skip)"
		return e
	}
	if limite() {
		return saltaLimite(aperto.numero)
	}
	*scritture++
	if imp.DryRun {
		e.Action = azSarebbeAgg
		if imp.SeEsiste == "comment" {
			e.Action = azSarebbeComm
		}
		return e
	}
	if err := g.aggiorna(ctx, *aperto, v, prima, imp.SeEsiste == "update"); err != nil {
		e.Action, e.Reason = azErrore, err.Error()
		return e
	}
	e.Action = azAggiornato
	if imp.SeEsiste == "comment" {
		e.Action = azCommentato
	}
	return e
}
