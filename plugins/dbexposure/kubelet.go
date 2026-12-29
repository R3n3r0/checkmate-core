package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// --- kubelet -------------------------------------------------------------

// sondaKubelet chiede GET /pods sulla porta https del kubelet senza
// verificare il certificato (vedi nuovoHTTP).
func sondaKubelet(ctx context.Context, host string, porta int) Esito {
	s := nuovoHTTP(host, porta, true)
	st, _, corpo, troncato, err := s.richiedi(ctx, http.MethodGet, "/pods", nil)
	if err != nil {
		return s.esitoErrore(ctx, err)
	}
	if st == http.StatusUnauthorized || st == http.StatusForbidden {
		if strings.Contains(string(corpo), "Unauthorized") || strings.Contains(string(corpo), "Forbidden") || len(corpo) < 512 {
			return esitoNegato("GET /pods", st)
		}
		return esitoNonRiconosciuto
	}
	if st != http.StatusOK {
		return esitoNonRiconosciuto
	}
	if troncato {
		// Lista enorme: non si interpreta, ma l'inizio basta a riconoscerla.
		if !bytes.Contains(corpo[:min(len(corpo), 256)], []byte(`"PodList"`)) {
			return esitoNonRiconosciuto
		}
		return Esito{Stato: statoEsposto, Nota: "GET /pods accettato senza credenziali (lista oltre 1 MiB, non interpretata)", Evidenza: map[string]any{"truncated": true}}
	}
	var l struct {
		Kind  string `json:"kind"`
		Items []struct {
			Metadata struct {
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if json.Unmarshal(corpo, &l) != nil || l.Kind != "PodList" {
		return esitoNonRiconosciuto
	}
	ns := map[string]bool{}
	for _, it := range l.Items {
		ns[it.Metadata.Namespace] = true
	}
	elenco := make([]string, 0, len(ns))
	for n := range ns {
		elenco = append(elenco, n)
	}
	sort.Strings(elenco)
	return Esito{
		Stato:    statoEsposto,
		Nota:     fmt.Sprintf("GET /pods accettato senza credenziali (%d pod): il kubelet accetta richieste anonime", len(l.Items)),
		Evidenza: map[string]any{"pods_total": len(l.Items), "namespaces": nomi(elenco)},
	}
}
