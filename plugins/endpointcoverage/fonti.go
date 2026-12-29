package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

// URL delle fonti. Le variabili *_URL esistono per i test e non stanno nella
// config del nodo: chi modifica un workflow potrebbe dirottare le richieste,
// e con loro il token, verso un proprio server.
const (
	urlLogin = "https://login.microsoftonline.com"
	urlGraph = "https://graph.microsoft.com"

	envLogin    = "ENDPOINT_COVERAGE_LOGIN_URL"
	envDefender = "ENDPOINT_COVERAGE_DEFENDER_URL"
	envGraph    = "ENDPOINT_COVERAGE_GRAPH_URL"

	// maxPagina e' il tetto al corpo di una pagina: 10000 macchine di
	// Defender stanno sotto i 40 MiB.
	maxPagina   = 64 << 20
	maxToken    = 64 << 10
	maxRiprove  = 3
	maxAttesa   = time.Minute
	userAgent   = "checkmate-endpoint-coverage/0.1"
	scopeDefend = "https://api.securitycenter.microsoft.com/.default"
	scopeGraph  = "https://graph.microsoft.com/.default"
)

// hostDefender sono gli endpoint regionali della API di Defender for
// Endpoint.
var hostDefender = map[string]string{
	"global": "https://api.securitycenter.microsoft.com",
	"eu":     "https://api-eu.securitycenter.microsoft.com",
	"us":     "https://api-us.securitycenter.microsoft.com",
	"uk":     "https://api-uk.securitycenter.microsoft.com",
}

// limiteDefender: la API ammette 100 chiamate al minuto per tenant. Il
// limitatore e' globale al processo perche' il plugin subprocess vive fra
// un'esecuzione e l'altra.
var limiteDefender = &enrich.Limitatore{Max: 90, Finestra: time.Minute}

// Dispositivo e' un dispositivo visto da una fonte EDR o MDM.
type Dispositivo struct {
	Fonte  string
	ID     string
	Nome   string
	IP     []string
	Visto  time.Time
	OS     string
	Agente string
	// Defender: healthStatus, onboardingStatus, defenderAvStatus.
	Salute     string
	Onboarding string
	AV         string
	// Intune: complianceState.
	Conformita string
}

// Elenco e' l'esito di una fonte.
type Elenco struct {
	Fonte       string
	Dispositivi []*Dispositivo
	Errore      string
	Pagine      int
}

// clientHTTP e' sostituibile nei test.
var clientHTTP = enrich.Client

// leggiDefender legge le macchine di Defender for Endpoint.
func leggiDefender(ctx context.Context, o opzioni) Elenco {
	el := Elenco{Fonte: fonteDefender}
	hc := clientHTTP()
	base, err := enrich.BaseURL(envDefender, hostDefender[o.regione])
	if err != nil {
		el.Errore = err.Error()
		return el
	}
	tok, err := token(ctx, hc, o, scopeDefend)
	if err != nil {
		el.Errore = err.Error()
		return el
	}
	el.Dispositivi = []*Dispositivo{}
	n, troncato, err := pagine(ctx, hc, tok, base+"/api/machines?$top=10000", o.maxDispositivi, limiteDefender, func(v json.RawMessage) error {
		var m struct {
			ID         string `json:"id"`
			Nome       string `json:"computerDnsName"`
			Visto      string `json:"lastSeen"`
			Salute     string `json:"healthStatus"`
			Onboarding string `json:"onboardingStatus"`
			AV         string `json:"defenderAvStatus"`
			OS         string `json:"osPlatform"`
			Agente     string `json:"agentVersion"`
			IP         string `json:"lastIpAddress"`
		}
		if err := json.Unmarshal(v, &m); err != nil {
			return fmt.Errorf("macchina non leggibile")
		}
		d := &Dispositivo{Fonte: fonteDefender, ID: pulisci(m.ID, 64), Nome: nomeHost(m.Nome), Salute: pulisci(m.Salute, 40),
			Onboarding: pulisci(m.Onboarding, 40), AV: pulisci(m.AV, 40), OS: pulisci(m.OS, 64), Agente: pulisci(m.Agente, 40)}
		d.Visto, _ = time.Parse(time.RFC3339Nano, m.Visto)
		if ip := ipValido(m.IP); ip != "" {
			d.IP = []string{ip}
		}
		el.Dispositivi = append(el.Dispositivi, d)
		return nil
	})
	el.Pagine = n
	switch {
	case err != nil:
		el.Errore = err.Error()
	case troncato:
		el.Errore = fmt.Sprintf("oltre %d macchine (max_devices)", o.maxDispositivi)
	}
	return el
}

// leggiIntune legge i dispositivi gestiti di Intune via Microsoft Graph.
func leggiIntune(ctx context.Context, o opzioni) Elenco {
	el := Elenco{Fonte: fonteIntune}
	hc := clientHTTP()
	base, err := enrich.BaseURL(envGraph, urlGraph)
	if err != nil {
		el.Errore = err.Error()
		return el
	}
	tok, err := token(ctx, hc, o, scopeGraph)
	if err != nil {
		el.Errore = err.Error()
		return el
	}
	el.Dispositivi = []*Dispositivo{}
	primo := base + "/v1.0/deviceManagement/managedDevices?$top=1000&$select=id,deviceName,complianceState,lastSyncDateTime,operatingSystem,osVersion"
	n, troncato, err := pagine(ctx, hc, tok, primo, o.maxDispositivi, nil, func(v json.RawMessage) error {
		var m struct {
			ID         string `json:"id"`
			Nome       string `json:"deviceName"`
			Conformita string `json:"complianceState"`
			Sync       string `json:"lastSyncDateTime"`
			OS         string `json:"operatingSystem"`
			Versione   string `json:"osVersion"`
		}
		if err := json.Unmarshal(v, &m); err != nil {
			return fmt.Errorf("dispositivo non leggibile")
		}
		d := &Dispositivo{Fonte: fonteIntune, ID: pulisci(m.ID, 64), Nome: nomeHost(m.Nome), Conformita: pulisci(m.Conformita, 40),
			OS: strings.TrimSpace(pulisci(m.OS, 40) + " " + pulisci(m.Versione, 40))}
		d.Visto, _ = time.Parse(time.RFC3339Nano, m.Sync)
		el.Dispositivi = append(el.Dispositivi, d)
		return nil
	})
	el.Pagine = n
	switch {
	case err != nil:
		el.Errore = err.Error()
	case troncato:
		el.Errore = fmt.Sprintf("oltre %d dispositivi (max_devices)", o.maxDispositivi)
	}
	return el
}
