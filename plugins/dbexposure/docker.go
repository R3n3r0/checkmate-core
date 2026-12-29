package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// --- Docker --------------------------------------------------------------

func sondaDocker(ctx context.Context, host string, porta int) Esito {
	s := nuovoHTTP(host, porta, false)
	st, _, corpo, _, err := s.richiedi(ctx, http.MethodGet, "/version", nil)
	if err != nil {
		return s.esitoErrore(ctx, err)
	}
	var v struct {
		Version    string `json:"Version"`
		APIVersion string `json:"ApiVersion"`
		Os         string `json:"Os"`
		Arch       string `json:"Arch"`
	}
	if st == http.StatusUnauthorized || st == http.StatusForbidden {
		// Un proxy di autenticazione davanti al demone: non si puo' sapere
		// che dietro ci sia Docker, ma la porta 2375 lo suggerisce.
		return Esito{Stato: statoAltro, Nota: fmt.Sprintf("GET /version risponde %d: probabile proxy di autenticazione", st)}
	}
	if st != http.StatusOK || json.Unmarshal(corpo, &v) != nil || v.APIVersion == "" || v.Version == "" {
		return esitoNonRiconosciuto
	}
	return Esito{
		Stato: statoEsposto, Versione: tronca(v.Version, 40),
		Nota:     "GET /version accettato senza credenziali: l'API di Docker e' aperta, e con essa il controllo dei container e dell'host",
		Evidenza: map[string]any{"api_version": tronca(v.APIVersion, 20), "os": tronca(v.Os, 20), "arch": tronca(v.Arch, 20)},
	}
}
