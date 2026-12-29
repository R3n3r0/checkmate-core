package main

// Revoca del certificato, CRL prima di tutto: la CRL indicata nel
// certificato si scarica (via netguard, con un tetto), se ne verifica la
// firma con il certificato dell'emittente e si cerca il numero di serie.
// Solo se il certificato non indica una CRL si chiede all'OCSP (o si legge la
// risposta OCSP pinzata dal server). Dal 2025 Let's Encrypt non offre piu'
// OCSP: un'OCSP assente non e' una debolezza.
//
// Questo file tiene i tipi, la cache delle CRL e il loro scaricamento; il
// controllo vero e proprio e' in revocacontrollo.go, SSLBL in sslbl.go.

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

const (
	maxCRL      = 32 << 20
	maxOCSP     = 64 << 10
	maxSSLBL    = 16 << 20
	ttlSSLBL    = 6 * time.Hour
	urlSSLBL    = "https://sslbl.abuse.ch/blacklist/sslblacklist.csv"
	envSSLBL    = "TLSDEEP_SSLBL_URL"
	timeoutHTTP = 30 * time.Second
)

// Stati della revoca.
const (
	revocaOK          = "good"
	revocaRevocato    = "revoked"
	revocaSconosciuto = "unknown"
	revocaNessunaInfo = "no-info"
)

// EsitoRevoca e' il controllo di revoca di un certificato.
type EsitoRevoca struct {
	Stato string `json:"status"`
	// Metodo: crl, ocsp, ocsp-stapled.
	Metodo string `json:"method,omitempty"`
	// Fonte e' la URL della CRL o dell'OCSP, senza query.
	Fonte        string    `json:"source,omitempty"`
	RevocatoIl   time.Time `json:"revoked_at,omitzero"`
	Motivo       int       `json:"reason,omitempty"`
	OCSPinAIA    bool      `json:"ocsp_in_aia"`
	Pinzata      bool      `json:"ocsp_stapled"`
	CRLScaduta   bool      `json:"crl_stale,omitempty"`
	FirmaNonVer  bool      `json:"crl_signature_unchecked,omitempty"`
	Avviso       string    `json:"warning,omitempty"`
	Seriale      string    `json:"serial"`
	Emittente    string    `json:"issuer"`
	ImprontaSHA1 string    `json:"sha1"`
}

// clientHTTP scarica CRL, OCSP e SSLBL: netguard, niente redirect verso
// altri host. I test lo sostituiscono.
var clientHTTP = func() *http.Client {
	c := enrich.Client()
	c.Timeout = timeoutHTTP
	return c
}

// cacheCRL vale per l'esecuzione: piu' indirizzi dello stesso host hanno di
// solito lo stesso certificato e la stessa CRL.
type cacheCRL struct {
	mu sync.Mutex
	m  map[string]*x509.RevocationList
	e  map[string]error
}

func nuovaCacheCRL() *cacheCRL {
	return &cacheCRL{m: map[string]*x509.RevocationList{}, e: map[string]error{}}
}

func (c *cacheCRL) prendi(ctx context.Context, u string) (*x509.RevocationList, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if l, ok := c.m[u]; ok {
		return l, nil
	}
	if err, ok := c.e[u]; ok {
		return nil, err
	}
	l, err := scaricaCRL(ctx, u)
	if err != nil {
		c.e[u] = err
		return nil, err
	}
	c.m[u] = l
	return l, nil
}

func scaricaCRL(ctx context.Context, u string) (*x509.RevocationList, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("URL della CRL non valida")
	}
	req.Header.Set("User-Agent", userAgent)
	corpo, _, err := enrich.Leggi(clientHTTP(), req, maxCRL)
	if err != nil {
		return nil, fmt.Errorf("CRL non scaricata: %s", enrich.Tronca(err.Error(), 200))
	}
	if blocco, _ := pem.Decode(corpo); blocco != nil {
		corpo = blocco.Bytes
	}
	l, err := x509.ParseRevocationList(corpo)
	if err != nil {
		return nil, fmt.Errorf("CRL non valida: %s", enrich.Tronca(err.Error(), 120))
	}
	return l, nil
}

// urlRevoca accetta solo http e https: i certificati indicano a volte LDAP,
// che il plugin non contatta.
func urlRevoca(s string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", false
	}
	return u.String(), true
}
