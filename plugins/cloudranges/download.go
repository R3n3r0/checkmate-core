package cloudranges

import (
	"context"
	"errors"
	"fmt"
	"go-va-continous-scanner/plugins/enrich"
	"net/http"
	"net/url"
	"strings"
)

// ---------------------------------------------------------------------------
// Download

// URL ritorna la URL di una fonte (per Azure, quella della pagina di
// download), tenendo conto di CLOUDRANGES_BASE_URL.
func URL(base, p string) string {
	if base != "" {
		switch p {
		case Azure:
			return base + "/azure.html"
		case Cloudflare:
			return base + "/cloudflare-v4.txt"
		default:
			return base + "/" + p + ".json"
		}
	}
	switch p {
	case AWS:
		return urlAWS
	case GCP:
		return urlGCP
	case Azure:
		return urlAzurePag
	case Cloudflare:
		return urlCloudflare
	case Fastly:
		return urlFastly
	case Oracle:
		return urlOracle
	}
	return ""
}

func get(ctx context.Context, u, accept string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, errors.New("richiesta non costruibile")
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", userAgent)
	corpo, _, err := enrich.Leggi(enrich.Client(), req, max)
	return corpo, err
}

// Scarica legge dalla fonte e interpreta l'elenco di un provider, senza
// cache e senza ripieghi: lo usa il generatore dello snapshot.
func Scarica(ctx context.Context, p string) ([]Intervallo, string, error) {
	if !noto(p) {
		return nil, "", fmt.Errorf("provider cloud %q sconosciuto", p)
	}
	base, err := enrich.BaseURL(EnvBaseURL, "")
	if err != nil {
		return nil, "", err
	}
	e, err := scarica(ctx, base, p)
	if err != nil {
		return nil, "", err
	}
	return e.intervalli, e.versione, nil
}

// scarica legge e interpreta l'elenco di un provider.
func scarica(ctx context.Context, base, p string) (*elenco, error) {
	var (
		corpo []byte
		err   error
	)
	switch p {
	case Azure:
		corpo, err = scaricaAzure(ctx, base)
	case Cloudflare:
		var v6 []byte
		corpo, err = get(ctx, URL(base, p), "text/plain", maxPagina)
		if err == nil {
			u6 := urlCloudfl6
			if base != "" {
				u6 = base + "/cloudflare-v6.txt"
			}
			v6, err = get(ctx, u6, "text/plain", maxPagina)
			corpo = append(append(corpo, '\n'), v6...)
		}
	default:
		corpo, err = get(ctx, URL(base, p), "application/json", maxCorpo)
	}
	if err != nil {
		return nil, err
	}
	iv, versione, err := Interpreta(p, corpo)
	if err != nil {
		return nil, err
	}
	return &elenco{intervalli: iv, versione: versione, letto: adesso()}, nil
}

// scaricaAzure trova nella pagina di download il link del file del giorno e
// lo scarica. Il link e' accettato solo sull'host di download di Microsoft.
func scaricaAzure(ctx context.Context, base string) ([]byte, error) {
	pagina, err := get(ctx, URL(base, Azure), "text/html", maxPagina)
	if err != nil {
		return nil, fmt.Errorf("pagina dei Service Tag: %v", err)
	}
	link, err := LinkAzure(pagina, base)
	if err != nil {
		return nil, err
	}
	return get(ctx, link, "application/json", maxCorpoAzure)
}

// LinkAzure estrae dalla pagina di download il link al file ServiceTags del
// giorno. Con base non vuota (test) l'host ammesso e' quello di base.
func LinkAzure(pagina []byte, base string) (string, error) {
	ammesso := hostDownloadMS
	schemi := map[string]bool{"https": true}
	if base != "" {
		b, err := url.Parse(base)
		if err != nil {
			return "", errors.New("base non valida")
		}
		ammesso = b.Host
		schemi[b.Scheme] = true
	}
	for _, m := range linkAzure.FindAll(pagina, 20) {
		u, err := url.Parse(string(m))
		if err != nil || !schemi[u.Scheme] || !strings.EqualFold(u.Host, ammesso) {
			continue
		}
		return u.String(), nil
	}
	return "", errors.New("link al file dei Service Tag non trovato nella pagina (la pagina potrebbe aver cambiato forma)")
}
