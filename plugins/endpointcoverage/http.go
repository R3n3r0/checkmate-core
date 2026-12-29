package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/netguard"
)

// token ottiene un token applicativo da Entra ID (client credentials).
// L'errore riporta il codice AADSTS, mai il segreto ne' il token.
func token(ctx context.Context, hc *http.Client, o opzioni, scope string) (string, error) {
	base, err := enrich.BaseURL(envLogin, urlLogin)
	if err != nil {
		return "", err
	}
	form := url.Values{"client_id": {o.cfg.ClientID}, "client_secret": {o.segreto}, "scope": {scope}, "grant_type": {"client_credentials"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/"+url.PathEscape(o.cfg.Tenant)+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", userAgent)
	corpo, st, err := enrich.Leggi(hc, req, maxToken)
	var r struct {
		Token  string `json:"access_token"`
		Errore string `json:"error"`
		Codici []int  `json:"error_codes"`
	}
	json.Unmarshal(corpo, &r)
	if err != nil {
		if r.Errore != "" {
			codici := make([]string, 0, len(r.Codici))
			for _, c := range r.Codici {
				codici = append(codici, "AADSTS"+strconv.Itoa(c))
			}
			return "", fmt.Errorf("Entra ID ha rifiutato le credenziali dell'app (status %d, %s %s): controlla tenant_id, client_id e la variabile indicata in client_secret_env", st, findingkit.Tronca(r.Errore, 40), strings.Join(codici, ","))
		}
		return "", fmt.Errorf("token Entra ID non ottenuto: %v", err)
	}
	if r.Token == "" {
		return "", fmt.Errorf("token Entra ID assente nella risposta")
	}
	return r.Token, nil
}

// pagine legge una collezione OData seguendo @odata.nextLink, che deve
// restare sullo stesso host della prima richiesta: altrimenti il token
// andrebbe a un server scelto da chi risponde. Si ferma a max elementi.
func pagine(ctx context.Context, hc *http.Client, tok, primo string, max int, limite *enrich.Limitatore, visita func(json.RawMessage) error) (int, bool, error) {
	inizio, err := url.Parse(primo)
	if err != nil {
		return 0, false, err
	}
	prossimo, n, letti := primo, 0, 0
	for prossimo != "" {
		u, err := url.Parse(prossimo)
		if err != nil || u.Scheme != inizio.Scheme || u.Host != inizio.Host {
			return n, false, fmt.Errorf("@odata.nextLink verso un altro host rifiutato")
		}
		corpo, err := richiesta(ctx, hc, tok, prossimo, limite)
		if err != nil {
			return n, false, err
		}
		n++
		var p struct {
			Valori   []json.RawMessage `json:"value"`
			Prossimo string            `json:"@odata.nextLink"`
		}
		if err := json.Unmarshal(corpo, &p); err != nil {
			return n, false, fmt.Errorf("risposta non JSON alla pagina %d", n)
		}
		for _, v := range p.Valori {
			if letti >= max {
				return n, true, nil
			}
			if err := visita(v); err != nil {
				return n, false, err
			}
			letti++
		}
		prossimo = p.Prossimo
	}
	return n, false, nil
}

// richiesta esegue un GET con il token, rispettando 429 e Retry-After. Gli
// errori non contengono la URL ne' il token.
func richiesta(ctx context.Context, hc *http.Client, tok, u string, limite *enrich.Limitatore) ([]byte, error) {
	for tentativo := 0; ; tentativo++ {
		if limite != nil {
			if err := limite.Attendi(ctx); err != nil {
				return nil, fmt.Errorf("limite di richieste della fonte: %w", err)
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", userAgent)
		resp, err := hc.Do(req)
		if err != nil {
			return nil, fmt.Errorf("richiesta fallita: %v", netguard.SenzaURL(err))
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			attesa := retryAfter(resp.Header.Get("Retry-After"))
			resp.Body.Close()
			if tentativo >= maxRiprove || attesa > maxAttesa {
				return nil, fmt.Errorf("la fonte limita le richieste (status %d) oltre i tentativi consentiti", resp.StatusCode)
			}
			t := time.NewTimer(attesa)
			select {
			case <-ctx.Done():
				t.Stop()
				return nil, fmt.Errorf("interrotto: %w", ctx.Err())
			case <-t.C:
			}
			continue
		}
		corpo, err := io.ReadAll(io.LimitReader(resp.Body, maxPagina+1))
		resp.Body.Close()
		switch {
		case err != nil:
			return nil, fmt.Errorf("risposta interrotta: %v", netguard.SenzaURL(err))
		case len(corpo) > maxPagina:
			return nil, fmt.Errorf("pagina oltre %d MiB", maxPagina>>20)
		case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			return nil, fmt.Errorf("accesso negato (status %d): all'app servono i permessi applicativi di sola lettura (Machine.Read.All per Defender, DeviceManagementManagedDevices.Read.All per Intune) con il consenso dell'amministratore", resp.StatusCode)
		case resp.StatusCode != http.StatusOK:
			return nil, fmt.Errorf("status %d dalla fonte", resp.StatusCode)
		}
		return corpo, nil
	}
}

func retryAfter(v string) time.Duration {
	if s, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && s >= 0 {
		return time.Duration(s) * time.Second
	}
	return 5 * time.Second
}
