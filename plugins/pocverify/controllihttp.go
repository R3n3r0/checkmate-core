package main

// I controlli dell'allowlist che parlano HTTP: header di sicurezza mancante o
// debole, valore riflesso con un marcatore benigno, banner/versione da una
// singola risposta.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/netguard"
)

// --- (a) header HTTP mancante o debole --------------------------------------

var headerNoti = map[string]bool{
	"strict-transport-security": true,
	"content-security-policy":   true,
	"x-frame-options":           true,
	"x-content-type-options":    true,
	"referrer-policy":           true,
	"permissions-policy":        true,
}

func headerPredefinito(f plugincontract.Finding) string {
	if f.Kind == "http-header" && headerNoti[strings.ToLower(strings.TrimSpace(f.Key))] {
		return strings.ToLower(strings.TrimSpace(f.Key))
	}
	return "strict-transport-security"
}

// headerDebole dice se l'header è mancante o debole, con una motivazione. La
// valutazione è deterministica: non dipende dal modello.
func headerDebole(nome, val string) (bool, string) {
	v := strings.ToLower(strings.TrimSpace(val))
	if v == "" {
		return true, "assente"
	}
	switch nome {
	case "strict-transport-security":
		if strings.Contains(v, "max-age=0") || !strings.Contains(v, "max-age") {
			return true, "max-age assente o a zero"
		}
	case "x-content-type-options":
		if v != "nosniff" {
			return true, "diverso da nosniff"
		}
	case "x-frame-options":
		if v != "deny" && v != "sameorigin" {
			return true, "valore non restrittivo"
		}
	}
	return false, "presente"
}

func controlloHeader(ctx context.Context, p parametri, f plugincontract.Finding, s Scelta) (bool, string, map[string]any, error) {
	u, ok := urlDi(f)
	if !ok {
		return false, "", map[string]any{"errore": "asset senza host HTTP"}, errSenzaBersaglio
	}
	nome := strings.ToLower(strings.TrimSpace(s.Header))
	if !headerNoti[nome] {
		nome = headerPredefinito(f)
	}
	status, h, _, tv, err := getHTTP(ctx, p, u)
	prova := map[string]any{"url": u, "header": nome, "status": status}
	if tv != "" {
		prova["tls"] = tv
	}
	if err != nil {
		prova["errore"] = netguard.SenzaURL(err).Error()
		return false, u, prova, err
	}
	val := h.Get(nome)
	prova["valore"] = findingkit.Tronca(val, maxProvaTesto)
	debole, perche := headerDebole(nome, val)
	prova["giudizio"] = perche
	return debole, u, prova, nil
}

// --- (b) valore riflesso con un marcatore benigno ---------------------------

// marcatoreBenigno è un nonce alfanumerico generato dal plugin: MAI codice o
// script, così la verifica non introduce un payload XSS.
func marcatoreBenigno() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "pocverify0000"
	}
	return "pocverify" + hex.EncodeToString(b[:])
}

func controlloReflected(ctx context.Context, p parametri, f plugincontract.Finding, _ Scelta) (bool, string, map[string]any, error) {
	u, ok := urlDi(f)
	if !ok {
		return false, "", map[string]any{"errore": "asset senza host HTTP"}, errSenzaBersaglio
	}
	marker := marcatoreBenigno()
	full, err := aggiungiQuery(u, "pocverify", marker)
	if err != nil {
		return false, u, map[string]any{"errore": "URL non valida"}, err
	}
	status, _, corpo, _, err := getHTTP(ctx, p, full)
	prova := map[string]any{"url": full, "marcatore": marker, "status": status}
	if err != nil {
		prova["errore"] = netguard.SenzaURL(err).Error()
		return false, full, prova, err
	}
	riflesso := strings.Contains(corpo, marker)
	prova["riflesso"] = riflesso
	return riflesso, full, prova, nil
}

func aggiungiQuery(rawurl, chiave, valore string) (string, error) {
	u, err := url.Parse(rawurl)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set(chiave, valore)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// --- (c) banner / versione da una singola risposta --------------------------

func controlloBanner(ctx context.Context, p parametri, f plugincontract.Finding, s Scelta) (bool, string, map[string]any, error) {
	u, ok := urlDi(f)
	if !ok {
		return false, "", map[string]any{"errore": "asset senza host HTTP"}, errSenzaBersaglio
	}
	status, h, _, tv, err := getHTTP(ctx, p, u)
	server := h.Get("Server")
	powered := h.Get("X-Powered-By")
	prova := map[string]any{"url": u, "status": status, "server": findingkit.Tronca(server, maxProvaTesto), "x_powered_by": findingkit.Tronca(powered, maxProvaTesto)}
	if tv != "" {
		prova["tls"] = tv
	}
	if err != nil {
		prova["errore"] = netguard.SenzaURL(err).Error()
		return false, u, prova, err
	}
	atteso := strings.TrimSpace(s.Atteso)
	if atteso == "" {
		prova["nota"] = "nessuna versione attesa: banner raccolto, nessun confronto"
		return false, u, prova, nil
	}
	// Confronto LETTERALE (niente regex dal modello): nessuna ReDoS.
	banner := strings.ToLower(server + " " + powered + " " + tv)
	match := strings.Contains(banner, strings.ToLower(atteso))
	prova["atteso"] = findingkit.Tronca(atteso, maxProvaTesto)
	prova["match"] = match
	return match, u, prova, nil
}
