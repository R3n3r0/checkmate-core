package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
	"go-va-continous-scanner/plugins/netguard"
)

// maxRisposta limita quanto si legge dalla risposta del destinatario: serve
// solo a diagnosticare un errore, non a portare dati nel flow.
const maxRisposta = 64 << 10

// risolviURL preferisce sempre la variabile d'ambiente: se e' indicata ma
// vuota si fallisce, invece di ripiegare silenziosamente su una URL in chiaro
// che l'utente credeva superata.
func risolviURL(cfg config) (string, error) {
	if n := strings.TrimSpace(cfg.URLEnv); n != "" {
		v := strings.TrimSpace(os.Getenv(n))
		if v == "" {
			return "", fmt.Errorf("la variabile d'ambiente %q e' vuota o non impostata: contiene la URL di consegna", n)
		}
		return v, nil
	}
	if u := strings.TrimSpace(cfg.URL); u != "" {
		return u, nil
	}
	return "", fmt.Errorf("URL mancante: imposta url oppure url_env")
}

// senzaURL toglie la URL dagli errori di net/http, che la riportano per
// intero. La URL di un webhook è essa stessa un segreto (quelle di Slack
// contengono il token), e arriva spesso da url_env proprio per non comparire
// in chiaro: l'errore finisce nella risposta dell'API e nello storico dei run.
func senzaURL(err error) error {
	var ue *neturl.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

func inviaHTTP(ctx context.Context, cfg config, corpo []byte) (string, error) {
	url, err := risolviURL(cfg)
	if err != nil {
		return "", err
	}
	esito, _, err := postaJSON(ctx, cfg, url, corpo)
	return esito, err
}

// postaJSON manda corpo in POST a url e ritorna l'esito e un estratto della
// risposta (al massimo maxRisposta byte), che alcuni destinatari usano per
// dire che qualcosa e' andato storto anche con uno status 200.
func postaJSON(ctx context.Context, cfg config, url string, corpo []byte) (string, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(corpo))
	if err != nil {
		return "", nil, fmt.Errorf("richiesta non valida: %w", senzaURL(err))
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	// Niente timeout sul client: lo da' gia' il contesto (timeout_ms).
	resp, err := netguard.Client(0).Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("consegna fallita: %w", senzaURL(err))
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxRisposta))
	if resp.StatusCode >= 300 {
		// Il corpo non e' fidato: un estratto su una riga, senza la URL (che
		// per Slack e' il segreto) ne' in chiaro ne' in base64.
		return "", nil, fmt.Errorf("il destinatario ha risposto %s: %s", resp.Status, consegna.Estratto(b, url))
	}
	return fmt.Sprintf("consegnato (%s)", resp.Status), b, nil
}
