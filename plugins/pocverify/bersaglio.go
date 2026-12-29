package main

// Derivazione del bersaglio: SOLO dall'asset del finding, mai da un campo
// scelto dal modello. Più gli aiuti per una singola GET via netguard.

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/netguard"
)

// urlDi costruisce la URL HTTP(S) del bersaglio a partire dall'asset. Se
// l'asset è già una URL http(s) la usa; altrimenti compone schema e porta
// dall'host e dalla porta del finding. Il modello non interviene mai.
func urlDi(f plugincontract.Finding) (string, bool) {
	a := strings.TrimSpace(f.Asset)
	if strings.Contains(a, "://") {
		if u, err := url.Parse(a); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" {
			return a, true
		}
	}
	h := findingkit.Host(f.Asset)
	if h == "" {
		return "", false
	}
	pr := findingkit.Porta(f)
	schema := "http"
	if pr == 443 || pr == 8443 {
		schema = "https"
	}
	hostport := h
	if pr != 0 && pr != 80 && pr != 443 {
		hostport = net.JoinHostPort(h, strconv.Itoa(pr))
	}
	return schema + "://" + hostport + "/", true
}

// getHTTP esegue una sola GET via netguard e legge un corpo limitato.
func getHTTP(ctx context.Context, p parametri, rawurl string) (status int, header http.Header, corpo, tlsVer string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawurl, nil)
	if err != nil {
		return 0, nil, "", "", fmt.Errorf("URL non valida")
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := netguard.Client(p.timeout).Do(req)
	if err != nil {
		return 0, nil, "", "", netguard.SenzaURL(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxCorpoHTTP))
	tv := ""
	if resp.TLS != nil {
		tv = versioneTLS(resp.TLS.Version)
	}
	return resp.StatusCode, resp.Header, string(b), tv, nil
}

func versioneTLS(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	}
	return ""
}
