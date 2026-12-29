package main

// Riconoscimento di CDN e WAF da tre segnali indipendenti: il CNAME del
// nome, gli intervalli IP pubblicati dai provider e gli header della
// risposta. Gli intervalli di Cloudflare, Fastly, CloudFront e Azure Front
// Door vengono da plugins/cloudranges; quelli di Imperva dalla sua API
// pubblica, con uno snapshot incorporato se l'API non risponde. Akamai e
// Sucuri non pubblicano un elenco utilizzabile: si riconoscono dal CNAME e
// dagli header.

import (
	"context"
	"net/http"
	"net/netip"
	"strings"

	"go-va-continous-scanner/plugins/cloudranges"
)

// Provider e' una CDN o un WAF del catalogo.
type Provider struct {
	ID   string
	Nome string
	// WAF: il prodotto nasce come WAF o lo include di serie. Un bypass
	// dell'origine annulla le sue regole, quindi vale di piu'.
	WAF bool
	// CNAME sono i suffissi dei nomi canonici del provider.
	CNAME []string
	// Header: nome in minuscolo -> sottostringa del valore in minuscolo
	// ("" = basta la presenza).
	Header [][2]string
	// HaIntervalli: il provider pubblica i suoi intervalli IP, quindi un
	// indirizzo del nome fuori da quegli intervalli e' un accesso diretto.
	HaIntervalli bool
}

var catalogoProvider = []Provider{
	{ID: "cloudflare", Nome: "Cloudflare", WAF: true, CNAME: []string{"cdn.cloudflare.net", "cloudflare.net"},
		Header: [][2]string{{"cf-ray", ""}, {"server", "cloudflare"}}, HaIntervalli: true},
	{ID: "akamai", Nome: "Akamai", WAF: true,
		CNAME:  []string{"edgekey.net", "edgesuite.net", "akamaiedge.net", "akamaized.net", "akamaihd.net", "akamai.net", "akamaitechnologies.com"},
		Header: [][2]string{{"server", "akamaighost"}, {"x-akamai-transformed", ""}, {"akamai-grn", ""}, {"server", "akamainetstorage"}}},
	{ID: "imperva", Nome: "Imperva (Incapsula)", WAF: true, CNAME: []string{"incapdns.net", "impervadns.net"},
		Header: [][2]string{{"x-iinfo", ""}, {"x-cdn", "incapsula"}, {"x-cdn", "imperva"}}, HaIntervalli: true},
	{ID: "sucuri", Nome: "Sucuri", WAF: true, CNAME: []string{"sucuridns.com"},
		Header: [][2]string{{"x-sucuri-id", ""}, {"server", "sucuri"}}},
	{ID: "fastly", Nome: "Fastly", CNAME: []string{"fastly.net", "fastlylb.net"},
		Header: [][2]string{{"x-fastly-request-id", ""}, {"fastly-debug-digest", ""}}, HaIntervalli: true},
	{ID: "cloudfront", Nome: "Amazon CloudFront", CNAME: []string{"cloudfront.net"},
		Header: [][2]string{{"x-amz-cf-id", ""}, {"x-amz-cf-pop", ""}}, HaIntervalli: true},
	{ID: "azure-front-door", Nome: "Azure Front Door", CNAME: []string{"azurefd.net", "azureedge.net", "t-msedge.net"},
		Header: [][2]string{{"x-azure-ref", ""}}, HaIntervalli: true},
	{ID: "bunny", Nome: "Bunny CDN", CNAME: []string{"b-cdn.net"},
		Header: [][2]string{{"server", "bunnycdn"}, {"cdn-requestid", ""}}},
}

func providerDi(id string) *Provider {
	for i := range catalogoProvider {
		if catalogoProvider[i].ID == id {
			return &catalogoProvider[i]
		}
	}
	return nil
}

// daCNAME ritorna il provider del nome canonico, se e' di uno del catalogo.
func daCNAME(cname string) string {
	c := strings.TrimSuffix(strings.ToLower(cname), ".")
	for _, p := range catalogoProvider {
		for _, s := range p.CNAME {
			if c == s || strings.HasSuffix(c, "."+s) {
				return p.ID
			}
		}
	}
	return ""
}

// daHeader ritorna i provider riconosciuti dagli header, ciascuno con
// l'header che l'ha rivelato.
func daHeader(h http.Header) map[string]string {
	out := map[string]string{}
	for _, p := range catalogoProvider {
		for _, r := range p.Header {
			v, ok := h[http.CanonicalHeaderKey(r[0])]
			if !ok || len(v) == 0 {
				continue
			}
			if r[1] == "" || strings.Contains(strings.ToLower(strings.Join(v, " ")), r[1]) {
				out[p.ID] = r[0]
				break
			}
		}
	}
	return out
}

// etichettatore da' il provider di edge di un IP, "" se nessuno.
type etichettatore interface {
	Edge(ip netip.Addr) string
}

// intervalli combina l'indice di cloudranges con gli intervalli di Imperva.
type intervalli struct {
	idx     *cloudranges.Indice
	imperva []netip.Prefix
}

func (iv *intervalli) Edge(ip netip.Addr) string {
	ip = ip.Unmap()
	for _, p := range iv.imperva {
		if p.Contains(ip) {
			return "imperva"
		}
	}
	for _, e := range iv.idx.Cerca(ip) {
		switch {
		case e.Provider == cloudranges.Cloudflare:
			return "cloudflare"
		case e.Provider == cloudranges.Fastly:
			return "fastly"
		case e.Provider == cloudranges.AWS && strings.EqualFold(e.Servizio, "CLOUDFRONT"):
			return "cloudfront"
		case e.Provider == cloudranges.Azure && strings.HasPrefix(strings.ToLower(e.Servizio), "azurefrontdoor"):
			return "azure-front-door"
		}
	}
	return ""
}

// caricaIntervalli e' sostituibile nei test.
var caricaIntervalli = func(ctx context.Context, offline bool) (etichettatore, []string, error) {
	idx, err := cloudranges.Carica(ctx, cloudranges.Opzioni{
		Provider:     []string{cloudranges.AWS, cloudranges.Azure, cloudranges.Cloudflare, cloudranges.Fastly},
		SoloSnapshot: offline,
	})
	if err != nil {
		return nil, nil, err
	}
	avvisi := idx.Avvisi()
	imp, avviso := intervalliImperva(ctx, offline)
	if avviso != "" {
		avvisi = append(avvisi, avviso)
	}
	return &intervalli{idx: idx, imperva: imp}, avvisi, nil
}
