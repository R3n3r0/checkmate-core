package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

func preparaHTTP(o *oggetto) error {
	grezzo := strings.TrimSpace(o.Bersaglio)
	if len(grezzo) > maxLunghezzaURL {
		return fmt.Errorf("URL di %d caratteri, al massimo %d", len(grezzo), maxLunghezzaURL)
	}
	u, err := url.Parse(grezzo)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("URL non valida: %s — attesa http:// o https://", netguard.Oscura(grezzo))
	}
	if u.User != nil {
		// Le credenziali finirebbero nella Key del finding e nei log.
		return fmt.Errorf("URL con credenziali non ammessa: %s", netguard.Oscura(grezzo))
	}
	u.Fragment = ""
	if len(o.Ignora) > maxIgnora {
		return fmt.Errorf("ignore: %d espressioni, al massimo %d", len(o.Ignora), maxIgnora)
	}
	for i, e := range o.Ignora {
		if len(e) > maxLunghezzaRegex {
			return fmt.Errorf("ignore[%d]: espressione di %d caratteri, al massimo %d", i, len(e), maxLunghezzaRegex)
		}
		re, err := regexp.Compile(e)
		if err != nil {
			return fmt.Errorf("ignore[%d]: espressione non valida: %v", i, err)
		}
		o.regole = append(o.regole, re)
	}
	origine := u.Scheme + "://" + strings.ToLower(u.Host)
	percorso := u.EscapedPath()
	if percorso == "" {
		percorso = "/"
	}
	o.url, o.asset = u.String(), origine
	o.descr = "la pagina " + origine + percorso
	o.chiave = "http/" + origine + percorso
	if u.RawQuery != "" {
		// La query puo' contenere un token: nella Key ne va solo l'impronta.
		s := sha256.Sum256([]byte(u.RawQuery))
		o.chiave += "?" + hex.EncodeToString(s[:4])
	}
	return nil
}

// osservaHTTP scarica la pagina (al massimo maxByte), toglie le parti da
// ignorare e calcola l'impronta di status e contenuto.
func osservaHTTP(ctx context.Context, o *oggetto, maxByte int, timeout time.Duration) osservazione {
	tr := netguard.Transport()
	tr.TLSClientConfig = &tls.Config{RootCAs: radiciTLS, InsecureSkipVerify: o.TLSInsicuro} //nolint:gosec // scelta esplicita dell'utente
	tr.MaxResponseHeaderBytes = 64 << 10
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: netguard.LimitaRedirect}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.url, nil)
	if err != nil {
		return osservazione{err: netguard.SenzaURL(err)}
	}
	req.Header.Set("User-Agent", agente)
	resp, err := client.Do(req)
	if err != nil {
		return osservazione{err: netguard.SenzaURL(err)}
	}
	defer resp.Body.Close()
	corpo, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxByte)+1))
	if err != nil {
		return osservazione{err: fmt.Errorf("lettura della pagina: %w", netguard.SenzaURL(err))}
	}
	troncato := len(corpo) > maxByte
	if troncato {
		corpo = corpo[:maxByte]
	}
	letti := len(corpo)
	corpo = TogliDinamico(corpo, o.regole)
	h := sha256.New()
	fmt.Fprintf(h, "status=%d\n", resp.StatusCode)
	h.Write(corpo)
	dettagli := map[string]any{
		"status": resp.StatusCode, "bytes": letti, "truncated": troncato,
		"content_type": tronca(resp.Header.Get("Content-Type"), 100), "ignore_rules": len(o.regole),
	}
	if resp.Request != nil && resp.Request.URL != nil {
		f := resp.Request.URL
		dettagli["final_url"] = f.Scheme + "://" + f.Host + f.EscapedPath()
	}
	return osservazione{impronta: hex.EncodeToString(h.Sum(nil)), dettagli: dettagli}
}

// TogliDinamico toglie dal contenuto le corrispondenze di ogni regola, in
// ordine. RE2 ha tempo lineare: una regola ostile non blocca il plugin.
func TogliDinamico(corpo []byte, regole []*regexp.Regexp) []byte {
	for _, re := range regole {
		corpo = re.ReplaceAll(corpo, nil)
	}
	return corpo
}

// radiciTLS sono le radici per la verifica delle pagine https: nil vuol dire
// quelle di sistema. I test vi mettono il certificato di httptest.
var radiciTLS *x509.CertPool
