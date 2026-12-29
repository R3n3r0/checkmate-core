package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// URL dell'API CVE 2.0 di NVD. EnvURLNVD la sostituisce, e serve ai test: in
// produzione non c'e' motivo di cambiarla, e non e' esposta nella config del
// nodo, dove chiunque modifichi il workflow potrebbe dirottare le richieste
// (con la chiave API nell'header) verso un proprio server.
const (
	urlNVD    = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	EnvURLNVD = "CVE_LOOKUP_NVD_URL"
)

// maxRispostaNVD e' il tetto a una risposta: 2000 CVE con tutte le metriche
// stanno sotto i 16 MiB; oltre c'e' qualcosa che non va.
const maxRispostaNVD = 16 << 20

// Limiti di NVD: 5 richieste ogni 30 secondi senza chiave, 50 con la chiave.
const (
	richiesteSenzaChiave = 5
	richiesteConChiave   = 50
)

// finestraNVD e' la finestra dei limiti; variabile per i test.
var finestraNVD = 30 * time.Second

// errLimiteNVD: NVD ha risposto 403/429/503, che per lui vuol dire "troppe
// richieste" (o chiave non valida). Insistere peggiora le cose.
var errLimiteNVD = errors.New("NVD ha rifiutato la richiesta")

// errTempo: il prossimo slot libero cade oltre la scadenza del nodo.
var errTempo = errors.New("tempo esaurito prima della prossima richiesta consentita")

// limitatore tiene la storia delle richieste nella finestra. E' globale al
// processo: il plugin subprocess vive a lungo e serve piu' esecuzioni, che
// condividono lo stesso limite verso NVD.
type limitatore struct {
	mu     sync.Mutex
	storia []time.Time
}

var limiteNVD = &limitatore{}

// attendi blocca finche' una richiesta e' consentita con al massimo max
// richieste nella finestra.
func (l *limitatore) attendi(ctx context.Context, max int) error {
	for {
		l.mu.Lock()
		ora := time.Now()
		tenute := l.storia[:0]
		for _, t := range l.storia {
			if ora.Sub(t) < finestraNVD {
				tenute = append(tenute, t)
			}
		}
		l.storia = tenute
		if len(l.storia) < max {
			l.storia = append(l.storia, ora)
			l.mu.Unlock()
			return nil
		}
		attesa := finestraNVD - ora.Sub(l.storia[0])
		l.mu.Unlock()

		if d, ok := ctx.Deadline(); ok && ora.Add(attesa).After(d) {
			return errTempo
		}
		t := time.NewTimer(attesa)
		select {
		case <-ctx.Done():
			t.Stop()
			return errTempo
		case <-t.C:
		}
	}
}

// clientNVD interroga l'API.
type clientNVD struct {
	base   string
	chiave string
	http   *http.Client
}

func nuovoClientNVD(chiave string) (*clientNVD, error) {
	base := urlNVD
	if v := strings.TrimSpace(os.Getenv(EnvURLNVD)); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return nil, fmt.Errorf("%s non e' una URL http(s) valida", EnvURLNVD)
		}
		base = v
	}
	hc := netguard.Client(0)
	// La chiave viaggia in un header che net/http non toglie sui redirect
	// verso altri host (lo fa solo per Authorization e Cookie): un redirect
	// fuori dall'host di NVD la consegnerebbe a terzi.
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("redirect verso un altro host rifiutato")
		}
		return netguard.LimitaRedirect(req, via)
	}
	return &clientNVD{base: base, chiave: chiave, http: hc}, nil
}

func (c *clientNVD) massimo() int {
	if c.chiave != "" {
		return richiesteConChiave
	}
	return richiesteSenzaChiave
}

// cerca chiede le CVE di un CPE. modo e' "cpe_name" o "virtual".
func (c *clientNVD) cerca(ctx context.Context, cpe, modo string, perPagina int) (*rispostaNVD, error) {
	if err := limiteNVD.attendi(ctx, c.massimo()); err != nil {
		return nil, err
	}
	param := "cpeName"
	if modo == "virtual" {
		param = "virtualMatchString"
	}
	// noRejected e' un flag senza valore: si scrive a mano per non mandare
	// "noRejected=".
	q := param + "=" + url.QueryEscape(cpe) + fmt.Sprintf("&resultsPerPage=%d&noRejected", perPagina)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"?"+q, nil)
	if err != nil {
		return nil, fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "checkmate-cve-lookup/0.1")
	if c.chiave != "" {
		req.Header.Set("apiKey", c.chiave)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, netguard.SenzaURL(err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable:
		return nil, fmt.Errorf("%w (status %d): limite di richieste superato o chiave API non valida", errLimiteNVD, resp.StatusCode)
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("status 404: NVD non riconosce il CPE")
	case resp.StatusCode >= 400:
		return nil, fmt.Errorf("status %d da NVD", resp.StatusCode)
	}
	corpo, err := io.ReadAll(io.LimitReader(resp.Body, maxRispostaNVD+1))
	if err != nil {
		return nil, netguard.SenzaURL(err)
	}
	if len(corpo) > maxRispostaNVD {
		return nil, fmt.Errorf("risposta di NVD oltre %d MiB", maxRispostaNVD>>20)
	}
	var r rispostaNVD
	if err := json.Unmarshal(corpo, &r); err != nil {
		return nil, fmt.Errorf("risposta di NVD non interpretabile: %v", err)
	}
	return &r, nil
}
