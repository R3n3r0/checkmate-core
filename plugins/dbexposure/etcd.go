package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// --- etcd ----------------------------------------------------------------

// sondaEtcd legge /version e poi conta le chiavi con la range dell'API v3
// (count_only: nessun valore viene letto). Sulle versioni senza gateway v3
// prova GET /v2/keys, che elenca solo la radice.
func sondaEtcd(ctx context.Context, host string, porta int) Esito {
	s := nuovoHTTP(host, porta, false)
	st, _, corpo, _, err := s.richiedi(ctx, http.MethodGet, "/version", nil)
	if err != nil {
		return s.esitoErrore(ctx, err)
	}
	var v struct {
		Server  string `json:"etcdserver"`
		Cluster string `json:"etcdcluster"`
	}
	if st != http.StatusOK || json.Unmarshal(corpo, &v) != nil || v.Server == "" {
		return esitoNonRiconosciuto
	}
	e := Esito{Versione: tronca(v.Server, 40), Evidenza: map[string]any{"cluster_version": tronca(v.Cluster, 40)}}

	// "AA==" e' la chiave "\x00": con range_end uguale vuol dire "tutte le chiavi".
	st, _, corpo, _, err = s.richiedi(ctx, http.MethodPost, "/v3/kv/range", []byte(`{"key":"AA==","range_end":"AA==","count_only":true}`))
	if err == nil {
		if negatoEtcd(st, corpo) {
			e.Stato, e.Nota = statoAuth, fmt.Sprintf("range v3 rifiutata (%d)", st)
			return e
		}
		var r struct {
			Header map[string]any `json:"header"`
			Count  string         `json:"count"`
		}
		if st == http.StatusOK && json.Unmarshal(corpo, &r) == nil && r.Header != nil {
			n, _ := strconv.ParseInt(r.Count, 10, 64)
			e.Stato = statoEsposto
			e.Nota = fmt.Sprintf("range v3 accettata senza credenziali (%d chiavi): tutte le chiavi sono leggibili", n)
			e.Evidenza["keys_total"] = n
			e.Evidenza["api"] = "v3"
			return e
		}
	}
	st, _, corpo, _, err = s.richiedi(ctx, http.MethodGet, "/v2/keys/", nil)
	if err == nil {
		if negatoEtcd(st, corpo) {
			e.Stato, e.Nota = statoAuth, fmt.Sprintf("GET /v2/keys rifiutato (%d)", st)
			return e
		}
		var r struct {
			Action string `json:"action"`
			Node   struct {
				Nodes []any `json:"nodes"`
			} `json:"node"`
		}
		if st == http.StatusOK && json.Unmarshal(corpo, &r) == nil && r.Action == "get" {
			e.Stato = statoEsposto
			e.Nota = fmt.Sprintf("GET /v2/keys accettato senza credenziali (%d voci alla radice)", len(r.Node.Nodes))
			e.Evidenza["root_entries"] = len(r.Node.Nodes)
			e.Evidenza["api"] = "v2"
			return e
		}
	}
	e.Stato, e.Nota = statoRilevato, "etcd risponde a /version; lettura delle chiavi non verificata"
	return e
}

func negatoEtcd(st int, corpo []byte) bool {
	if st == http.StatusUnauthorized || st == http.StatusForbidden {
		return true
	}
	t := strings.ToLower(string(corpo))
	return st != http.StatusOK && (strings.Contains(t, "user name is empty") || strings.Contains(t, "invalid auth token") ||
		strings.Contains(t, "permission denied") || strings.Contains(t, "authentication"))
}
