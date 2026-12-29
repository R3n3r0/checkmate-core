package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// OTX: indicatori generali.
func (f *fonti) OTX(ctx context.Context, a enrich.Asset) (Osservazione, error) {
	o := Osservazione{Fonte: "otx"}
	tipo := "domain"
	switch {
	case a.IP.Is4():
		tipo = "IPv4"
	case a.IP.IsValid():
		tipo = "IPv6"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.otx+"/indicators/"+tipo+"/"+url.PathEscape(a.Nome)+"/general", nil)
	if err != nil {
		return o, fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("X-OTX-API-KEY", f.chiaveOTX)
	corpo, st, err := f.chiama(ctx, limiteOTX, req)
	if st == http.StatusNotFound {
		return o, nil
	}
	if err != nil {
		return o, fmt.Errorf("OTX: %w", err)
	}
	var r struct {
		Pulse struct {
			Conteggio int `json:"count"`
			Pulse     []struct {
				ID       string   `json:"id"`
				Nome     string   `json:"name"`
				Tag      []string `json:"tags"`
				Famiglie []struct {
					Nome string `json:"display_name"`
				} `json:"malware_families"`
				Avversario string `json:"adversary"`
			} `json:"pulses"`
		} `json:"pulse_info"`
	}
	if err := json.Unmarshal(corpo, &r); err != nil {
		return o, fmt.Errorf("OTX: risposta non interpretabile")
	}
	if r.Pulse.Conteggio <= 0 {
		return o, nil
	}
	famiglie, nomi := map[string]bool{}, []string{}
	for _, p := range r.Pulse.Pulse {
		for _, m := range p.Famiglie {
			if m.Nome != "" && len(famiglie) < maxEtichette {
				famiglie[enrich.Tronca(m.Nome, 60)] = true
			}
		}
		if len(nomi) < maxCampioni {
			nomi = append(nomi, enrich.Tronca(p.Nome, 120))
		}
	}
	o.Trovato = true
	o.Gravita = plugincontract.SeverityMedium
	o.Sintesi = fmt.Sprintf("%d pulse", r.Pulse.Conteggio)
	o.Evidence = map[string]any{"pulses": r.Pulse.Conteggio, "sample_pulses": nomi, "malware_families": chiavi(famiglie)}
	pagina := "hostname"
	if a.IP.IsValid() {
		pagina = "ip"
	} else if strings.Count(a.Nome, ".") == 1 {
		pagina = "domain"
	}
	o.Rif = []string{"https://otx.alienvault.com/indicator/" + pagina + "/" + url.PathEscape(a.Nome)}
	return o, nil
}
