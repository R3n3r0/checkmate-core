package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

// --- Elasticsearch / OpenSearch -----------------------------------------

func sondaElasticsearch(ctx context.Context, host string, porta int) Esito {
	s := nuovoHTTP(host, porta, false)
	st, h, corpo, _, err := s.richiedi(ctx, http.MethodGet, "/", nil)
	if err != nil {
		return s.esitoErrore(ctx, err)
	}
	if st == http.StatusUnauthorized || st == http.StatusForbidden {
		wa := strings.ToLower(h.Get("WWW-Authenticate"))
		if h.Get("X-Elastic-Product") != "" || strings.Contains(wa, "security") || bytes.Contains(corpo, []byte("security_exception")) {
			return esitoNegato("GET /", st)
		}
		return esitoNonRiconosciuto
	}
	var m struct {
		Name        string `json:"name"`
		ClusterName string `json:"cluster_name"`
		Tagline     string `json:"tagline"`
		Version     struct {
			Number       string `json:"number"`
			Distribution string `json:"distribution"`
		} `json:"version"`
	}
	if st != http.StatusOK || json.Unmarshal(corpo, &m) != nil || m.ClusterName == "" || m.Version.Number == "" {
		return esitoNonRiconosciuto
	}
	distribuzione := "elasticsearch"
	switch {
	case m.Version.Distribution == "opensearch":
		distribuzione = "opensearch"
	case strings.Contains(m.Tagline, "You Know, for Search"):
	default:
		return esitoNonRiconosciuto
	}
	return Esito{
		Stato: statoEsposto, Versione: tronca(m.Version.Number, 40),
		Nota:     "GET / accettato senza credenziali: nome del cluster e versione leggibili, e con ogni probabilita' anche gli indici",
		Evidenza: map[string]any{"cluster_name": tronca(m.ClusterName, maxLungNome), "distribution": distribuzione},
	}
}
