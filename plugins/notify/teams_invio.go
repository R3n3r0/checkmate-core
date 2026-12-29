package main

import (
	"bytes"
	"context"
	"fmt"
	neturl "net/url"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

// richiediHTTPS ammette solo URL https, salvo allow_insecure (laboratorio).
// L'errore non cita la URL: per Teams e' il segreto.
func richiediHTTPS(url string, permetti bool) error {
	u, err := neturl.Parse(url)
	if err != nil || u.Host == "" {
		return fmt.Errorf("la URL di consegna non e' valida")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if permetti {
			return nil
		}
		return fmt.Errorf("la URL di consegna usa http: il messaggio viaggerebbe in chiaro. Usa https, oppure allow_insecure per un laboratorio")
	}
	return fmt.Errorf("la URL di consegna deve usare https")
}

func inviaTeams(ctx context.Context, cfg config, corpo []byte) (string, error) {
	url, err := risolviURL(cfg)
	if err != nil {
		return "", err
	}
	if err := richiediHTTPS(url, cfg.PermettiChiro); err != nil {
		return "", err
	}
	esito, risposta, err := postaJSON(ctx, cfg, url, corpo)
	if err != nil {
		return "", err
	}
	// I vecchi incoming webhook rispondono 200 anche quando Teams scarta il
	// messaggio (troppo grande, limite di frequenza), con un testo che lo
	// dice: va trattato come un errore, non come una consegna.
	minuscolo := bytes.ToLower(risposta)
	if bytes.Contains(minuscolo, []byte("message delivery failed")) || bytes.Contains(minuscolo, []byte("returned http error")) {
		return "", fmt.Errorf("Teams ha scartato il messaggio: %s", consegna.Estratto(risposta, url))
	}
	return esito, nil
}
