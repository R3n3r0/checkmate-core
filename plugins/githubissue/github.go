package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

// etichetteIgnorate e' il motivo riportato quando GitHub crea l'issue ma
// scarta le etichette: succede, senza errore, se il token non ha accesso in
// scrittura al repository. Senza l'etichetta la deduplicazione non lo
// ritrova, e ogni run aprirebbe un doppione.
const etichetteIgnorate = "GitHub ha scartato l'etichetta di deduplicazione: il token non puo' assegnare etichette. Creazioni sospese; dai al token accesso in scrittura o usa dedupe=marker"

// crea apre l'issue. Il motivo, se non vuoto, segnala che l'issue e' stato
// creato ma senza l'etichetta di deduplicazione.
func (c *client) crea(ctx context.Context, v consegna.Voce) (n int, url, motivo string, err error) {
	r, err := c.chiama(ctx, c.creazione, http.MethodPost, c.repo()+"/issues", "creazione dell'issue",
		map[string]any{"title": sommario(v), "body": corpo(v), "labels": c.etichette(v)})
	if err != nil {
		return 0, "", "", err
	}
	var a issueAPI
	if json.Unmarshal(r.Corpo, &a) != nil || a.Number <= 0 {
		return 0, "", "", fmt.Errorf("creazione dell'issue: risposta senza un numero valido")
	}
	is := a.issue()
	if c.imp.Dedupe == "label" && !contieneEtichetta(is.etichette, consegna.Etichetta(v.Impronta)) {
		motivo = etichetteIgnorate
	}
	return is.numero, is.url, motivo, nil
}

func contieneEtichetta(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (c *client) commenta(ctx context.Context, n int, righe ...string) error {
	var parti []string
	for _, r := range righe {
		parti = append(parti, md(r))
	}
	_, err := c.chiama(ctx, c.creazione, http.MethodPost, fmt.Sprintf("%s/issues/%d/comments", c.repo(), n),
		fmt.Sprintf("commento su #%d", n), map[string]any{"body": strings.Join(parti, "\n\n")})
	return err
}

func (c *client) aggiorna(ctx context.Context, is issue, v consegna.Voce, prima string, completo bool) error {
	campi := map[string]any{"labels": c.riallinea(is, v)}
	if completo {
		campi["title"] = sommario(v)
		campi["body"] = corpo(v)
	}
	if _, err := c.chiama(ctx, c.idempotente, http.MethodPatch, fmt.Sprintf("%s/issues/%d", c.repo(), is.numero),
		fmt.Sprintf("aggiornamento di #%d", is.numero), campi); err != nil {
		return err
	}
	righe := []string{"checkmate: il finding è cambiato."}
	if prima != string(v.Severity) {
		if prima == "" {
			prima = "non registrata"
		}
		righe = append(righe, fmt.Sprintf("Gravità: %s (prima: %s).", v.Severity, prima))
	}
	if is.titolo != sommario(v) {
		righe = append(righe, "Titolo: "+v.Title)
	}
	return c.commenta(ctx, is.numero, righe...)
}

func (c *client) riapri(ctx context.Context, is issue, v consegna.Voce) error {
	campi := map[string]any{"state": "open", "labels": c.riallinea(is, v), "title": sommario(v), "body": corpo(v)}
	if _, err := c.chiama(ctx, c.idempotente, http.MethodPatch, fmt.Sprintf("%s/issues/%d", c.repo(), is.numero),
		fmt.Sprintf("riapertura di #%d", is.numero), campi); err != nil {
		return err
	}
	return c.commenta(ctx, is.numero, "checkmate: il finding è ricomparso, issue riaperto.",
		fmt.Sprintf("Gravità: %s.", v.Severity))
}
