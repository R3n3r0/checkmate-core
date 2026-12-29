package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// --- CouchDB -------------------------------------------------------------

func sondaCouch(ctx context.Context, host string, porta int) Esito {
	s := nuovoHTTP(host, porta, false)
	st, h, corpo, _, err := s.richiedi(ctx, http.MethodGet, "/", nil)
	if err != nil {
		return s.esitoErrore(ctx, err)
	}
	var benvenuto struct {
		CouchDB string `json:"couchdb"`
		Version string `json:"version"`
	}
	_ = json.Unmarshal(corpo, &benvenuto)
	server := strings.Contains(h.Get("Server"), "CouchDB")
	if !(st == http.StatusOK && benvenuto.CouchDB != "") && !server {
		return esitoNonRiconosciuto
	}
	versione := tronca(benvenuto.Version, 40)
	if st == http.StatusUnauthorized || st == http.StatusForbidden {
		// require_valid_user: anche la radice chiede le credenziali.
		return Esito{Stato: statoAuth, Versione: versione, Nota: fmt.Sprintf("GET / risponde %d", st)}
	}
	st, _, corpo, _, err = s.richiedi(ctx, http.MethodGet, "/_all_dbs", nil)
	if err != nil {
		return Esito{Stato: statoRilevato, Versione: versione, Nota: "CouchDB risponde, /_all_dbs senza risposta"}
	}
	if st == http.StatusUnauthorized || st == http.StatusForbidden {
		return Esito{Stato: statoAuth, Versione: versione, Nota: fmt.Sprintf("GET /_all_dbs risponde %d", st)}
	}
	var db []string
	if st != http.StatusOK || json.Unmarshal(corpo, &db) != nil {
		return Esito{Stato: statoRilevato, Versione: versione, Nota: fmt.Sprintf("CouchDB risponde, /_all_dbs da' %d", st)}
	}
	return Esito{
		Stato: statoEsposto, Versione: versione,
		Nota:     fmt.Sprintf("GET /_all_dbs accettato senza credenziali (%d database): il server e' in \"admin party\" o concede la lista a tutti", len(db)),
		Evidenza: map[string]any{"databases": nomi(db), "databases_total": len(db)},
	}
}
