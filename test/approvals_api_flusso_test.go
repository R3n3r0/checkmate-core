package test

import (
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/approvals"
	"go-va-continous-scanner/services/runctx"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Il percorso intero: il run si ferma WAITING, la richiesta arriva alla
// notifica con i link, i link non restano nel database, il run resta in
// attesa dopo un riavvio, la decisione lo fa proseguire una volta sola.
func TestApprovazioneFermaEProsegue(t *testing.T) {
	envApprovazioni(t)
	p := &pianoApprovazioni{}
	router, db := avviaApprovazioni(t, p)
	wf := creaGrafoApprovazione(t, router, db, "ap-console", `{"title":"Apertura ticket","signed_links":true}`)

	w := call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, operatore)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var run dto.RunResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	require.Equal(t, model.RunWaiting, run.Status, run.Error)
	assert.Nil(t, run.FinishedAt, "un run in attesa non è finito")
	assert.Contains(t, run.Error, "in attesa di approvazione")
	assert.Equal(t, map[string]model.RunStatus{
		"sorgente": model.RunSuccess, "gate": model.RunWaiting, "notifica": model.RunSuccess,
		"dopo": model.RunSkipped, "rifiuto": model.RunSkipped,
	}, statiNodi(wf, run))

	// La notifica ha ricevuto la richiesta con i link, anche nel testo.
	avviso := p.ultimoAvviso()
	require.NotNil(t, avviso)
	sommario := fmt.Sprint(avviso["summary"])
	assert.Contains(t, sommario, "https://checkmate.example.com/approvals?id=")
	assert.Contains(t, sommario, "https://checkmate.example.com/approve#t=")
	approva, rifiuta := tokenDaiLink(t, avviso)

	// Nessun link firmato nel dettaglio del run, di nessun nodo.
	_, corpo := leggiRun(t, router, run.ID)
	assert.NotContains(t, corpo, approva)
	assert.NotContains(t, corpo, rifiuta)
	assert.Contains(t, corpo, runctx.Maschera)

	// Né nella richiesta: il database tiene solo l'hash del nonce.
	var riga model.Approval
	require.NoError(t, db.Where("run_id = ?", run.ID).First(&riga).Error)
	assert.Len(t, riga.NonceHash, 64)
	assert.NotContains(t, approva, riga.NonceHash)
	assert.Contains(t, riga.Summary, "apri 3 ticket")

	ap := approvazioneDelRun(t, router, run.ID, operatore)
	assert.Equal(t, "pending", ap.Status)
	assert.Equal(t, "Apertura ticket", ap.Title)
	assert.True(t, ap.CanDecide)
	assert.Equal(t, wf.Name, ap.WorkflowName)

	// Un run in attesa non si riprende a mano.
	w = call(router, http.MethodPost, fmt.Sprintf("/api/runs/%d/resume", run.ID), nil, operatore)
	assert.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "in attesa di approvazione")

	// Riavvio: il run resta in attesa, la richiesta aperta.
	router, _ = avviaApprovazioni(t, p)
	dopoRiavvio, _ := leggiRun(t, router, run.ID)
	require.Equal(t, model.RunWaiting, dopoRiavvio.Status)

	code, body := decidi(router, ap.ID, "forse", operatore)
	assert.Equal(t, http.StatusBadRequest, code, body)

	code, body = decidi(router, ap.ID, "approve", operatore)
	require.Equal(t, http.StatusOK, code, body)
	var decisa dto.ApprovalDTO
	require.NoError(t, json.Unmarshal([]byte(body), &decisa))
	assert.Equal(t, "approved", decisa.Status)
	assert.Equal(t, "token operator", decisa.DecidedBy)
	assert.Equal(t, approvals.ViaConsole, decisa.DecidedVia)
	assert.Equal(t, "verificato", decisa.Comment)
	assert.False(t, decisa.CanDecide)

	finito := aspettaRun(t, router, run.ID, model.RunSuccess)
	assert.Equal(t, run.ID, finito.ID, "prosegue lo stesso run")
	assert.NotNil(t, finito.FinishedAt)
	assert.Empty(t, finito.Error)
	assert.Equal(t, map[string]model.RunStatus{
		"sorgente": model.RunSuccess, "gate": model.RunSuccess, "notifica": model.RunSkipped,
		"dopo": model.RunSuccess, "rifiuto": model.RunSkipped,
	}, statiNodi(wf, finito))
	assert.Equal(t, 1, p.quante("ap-src"), "la sorgente non si riesegue")
	assert.Equal(t, 1, p.quante("ap-notifica"), "la richiesta non si notifica di nuovo")
	assert.Equal(t, 1, p.quante("ap-dopo"))
	assert.Equal(t, 0, p.quante("ap-rifiuto"))
	for _, nr := range finito.NodeRuns {
		assert.False(t, nr.Reused, "i nodi eseguiti prima della pausa sono di questo run")
	}

	// La decisione vale una volta, dalla console come dal link.
	code, body = decidi(router, ap.ID, "reject", amministr)
	assert.Equal(t, http.StatusConflict, code, body)
	w = call(router, http.MethodPost, "/api/approval-links/decide", dto.ApprovalLinkRequest{Token: rifiuta}, nil)
	assert.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	w = call(router, http.MethodPost, "/api/approval-links/inspect", dto.ApprovalLinkRequest{Token: approva}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"status":"approved"`)

	// L'audit log registra la decisione.
	w = call(router, http.MethodGet, "/api/audit?size=50", nil, amministr)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), fmt.Sprintf("/api/approvals/%d/decision", ap.ID))
}

// Il link firmato decide senza login, una volta, solo per la decisione che
// porta; un token manomesso non vale.
func TestApprovazioneLinkFirmato(t *testing.T) {
	envApprovazioni(t)
	p := &pianoApprovazioni{}
	router, db := avviaApprovazioni(t, p)
	wf := creaGrafoApprovazione(t, router, db, "ap-link", `{"signed_links":true,"timeout_hours":2}`)

	code, run, body := eseguiRun(t, router, fmt.Sprintf("/api/workflows/%d/run", wf.ID))
	require.Equal(t, http.StatusUnauthorized, code, "senza token l'API resta chiusa: %s", body)
	w := call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, operatore)
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	require.Equal(t, model.RunWaiting, run.Status)
	approva, rifiuta := tokenDaiLink(t, p.ultimoAvviso())

	// Senza credenziali: inspect mostra la richiesta e la decisione.
	w = call(router, http.MethodPost, "/api/approval-links/inspect", dto.ApprovalLinkRequest{Token: rifiuta}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var letto dto.ApprovalLinkDTO
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &letto))
	assert.Equal(t, "pending", letto.Status)
	assert.Equal(t, "rejected", letto.Decision)
	assert.Equal(t, "Approvazione richiesta", letto.Title)

	for nome, tok := range map[string]string{
		"manomesso": strings.Replace(rifiuta, ".r.", ".a.", 1),
		"troncato":  rifiuta[:len(rifiuta)-4],
		"inventato": "1.a.9999999999.nonce.firma",
	} {
		w = call(router, http.MethodPost, "/api/approval-links/decide", dto.ApprovalLinkRequest{Token: tok}, nil)
		assert.Equal(t, http.StatusForbidden, w.Code, "%s: %s", nome, w.Body.String())
		assert.Contains(t, w.Body.String(), "link non valido o scaduto")
	}
	w = call(router, http.MethodPost, "/api/approval-links/decide", map[string]string{}, nil)
	assert.Equal(t, http.StatusBadRequest, w.Code)

	w = call(router, http.MethodPost, "/api/approval-links/decide", dto.ApprovalLinkRequest{Token: rifiuta, Comment: "non ora"}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"status":"rejected"`)

	finito := aspettaRun(t, router, run.ID, model.RunSuccess)
	assert.Equal(t, model.RunSuccess, statiNodi(wf, finito)["rifiuto"])
	assert.Equal(t, model.RunSkipped, statiNodi(wf, finito)["dopo"])
	assert.Equal(t, 1, p.quante("ap-rifiuto"))

	ap := approvazioneDelRun(t, router, run.ID, operatore)
	assert.Equal(t, "link firmato", ap.DecidedBy)
	assert.Equal(t, approvals.ViaLink, ap.DecidedVia)
	assert.Equal(t, "non ora", ap.Comment)

	// Monouso: né lo stesso link né quello di approvazione valgono più.
	for _, tok := range []string{rifiuta, approva} {
		w = call(router, http.MethodPost, "/api/approval-links/decide", dto.ApprovalLinkRequest{Token: tok}, nil)
		assert.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	}
}
