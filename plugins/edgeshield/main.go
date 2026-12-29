// edge-shield dice quali nomi stanno dietro una CDN o un WAF (Cloudflare,
// Akamai, Imperva, Sucuri, Fastly, CloudFront, Azure Front Door, Bunny) e
// quali no, e verifica se l'origine di un nome protetto risponde anche
// direttamente, saltando l'edge.
//
// Il riconoscimento usa il CNAME, gli intervalli IP pubblicati dai provider
// (plugins/cloudranges, piu' Imperva) e gli header di una GET alla radice.
// Per l'origine si prova ogni IP candidato (la porta origins: per esempio gli
// host di cloud-inventory) con lo SNI e l'Host del nome, e si confronta la
// risposta con quella dell'edge: impronta del body normalizzato, titolo,
// Location, certificato valido per il nome o con la stessa chiave pubblica.
//
// Nessuna tecnica di bypass: solo GET / con il nome del sito, senza
// credenziali, senza header falsificati, senza seguire redirect. Gli IP
// candidati passano dallo scope di netguard, come ogni altra connessione.
//
// Le uscite protected e unprotected separano i nomi: unprotected si attiva
// solo se non e' vuota, cosi' gli scanner pesanti (nuclei-scan) girano solo
// sui nomi senza protezione.
package main

import (
	"context"
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type edgeshield struct{}

func (edgeshield) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "edge-shield",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Riconosce CDN e WAF (Cloudflare, Akamai, Imperva, Fastly, CloudFront, Azure Front Door...) da CNAME, intervalli IP e header, e verifica se l'origine risponde anche direttamente su IP candidati. Separa i nomi protetti da quelli no; finding edge-exposure.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "hosts":{"type":"array","title":"Nomi","items":{"type":"string"},"maxItems":500,"description":"Nomi da esaminare. Vuoto = dalla porta hosts (un nome, una lista, l'uscita di subdomain-enum)"},
    "host_path":{"type":"string","title":"Nomi dal dato","description":"Campo da cui leggerli se in ingresso arrivano oggetti"},
    "origins":{"type":"array","title":"IP candidati come origine","items":{"type":"string"},"x-target":"host","maxItems":256,"description":"In più a quelli della porta origins"},
    "scheme":{"type":"string","title":"Schema","enum":["https","http"],"default":"https"},
    "port":{"type":"integer","title":"Porta","minimum":1,"maximum":65535,"description":"Vuoto = 443 (80 con http). Vale per l'edge e per le origini"},
    "origin_check":{"type":"boolean","title":"Prova le origini","default":true,"description":"Una GET / con SNI e Host del nome su ogni IP candidato"},
    "ranges_offline":{"type":"boolean","title":"Intervalli senza rete","default":false,"description":"Usa solo gli elenchi incorporati dei provider"},
    "max_hosts":{"type":"integer","title":"Massimo nomi","default":100,"minimum":1,"maximum":500},
    "max_origins":{"type":"integer","title":"Massimo IP candidati","default":64,"minimum":1,"maximum":256},
    "max_probes":{"type":"integer","title":"Massimo prove di origine","default":500,"minimum":1,"maximum":2000,"description":"Coppie nome-IP provate; oltre, i finding non vengono emessi"},
    "concurrency":{"type":"integer","title":"Richieste in parallelo","default":4,"minimum":1,"maximum":16},
    "request_timeout_ms":{"type":"integer","title":"Timeout per richiesta (ms)","default":8000,"minimum":1,"maximum":30000},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":180000,"minimum":1,"maximum":600000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "hosts", Type: plugincontract.TypeAny, Description: "Nomi da esaminare: un nome, una lista, oggetti con host o url, l'uscita subdomains di subdomain-enum"},
			{Name: "origins", Type: plugincontract.TypeAny, Description: "Facoltativo: IP candidati come origine (lista o oggetti con IP, come gli host di cloud-inventory)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "edgeshieldresult", Description: "Per nome: provider con i segnali, indirizzi, risposta dell'edge, esito di ogni origine provata; fonti degli intervalli e avvisi"},
			{Name: "protected", Type: plugincontract.TypeAny, Description: "I nomi dietro una CDN o un WAF: host, providers, waf"},
			{Name: "unprotected", Type: plugincontract.TypeAny, Description: "I nomi raggiungibili senza CDN né WAF, come lista di stringhe. Emessa solo se non vuota"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding edge-exposure: origin-bypass/<ip>, mixed-edge/<provider>, no-waf. Assente se un controllo non è andato a buon fine"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"host", "check", "target", "outcome", "severity", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Scansione pesante solo sui sottodomini senza protezione",
				Description: "subdomain-enum trova i nomi, edge-shield li divide: la porta unprotected (che scatta solo se c'è almeno un nome) passa a split, e nuclei-scan gira solo sugli host senza CDN né WAF, dove una vulnerabilità è davvero raggiungibile. Il bypass dell'origine non serve qui.",
				Config:      json.RawMessage(`{"origin_check":false}`),
				Chain:       []string{"subdomain-enum", "edge-shield", "split", "nuclei-scan", "notify"},
			},
			{
				Title:       "Origini cloud raggiungibili saltando il WAF",
				Description: "cloud-inventory, con iterate spento, manda tutti gli asset pubblici dell'organizzazione (uscita assets) alla porta origins: edge-shield prova ogni IP con SNI e Host dei siti dietro Cloudflare o Akamai. Un'origine che serve lo stesso sito è un bypass del WAF; finding-correlate e risk-score la mettono in cima.",
				Config:      json.RawMessage(`{"hosts":["www.example.com","shop.example.com"],"concurrency":2}`),
				Chain:       []string{"cloud-inventory", "edge-shield", "finding-correlate", "risk-score"},
			},
			{
				Title:       "IP di origine noti, sito su porta non standard",
				Description: "Gli IP dei server di origine si conoscono già: si indicano in origins. Il sito risponde sulla 8443; gli elenchi dei provider si usano senza rete, dallo snapshot incorporato.",
				Config:      json.RawMessage(`{"hosts":["portal.example.com"],"origins":["198.51.100.20","198.51.100.21"],"port":8443,"ranges_offline":true}`),
				Chain:       []string{"edge-shield", "jira-ticket"},
			},
		},
		// net:public per gli intervalli IP dei provider (Imperva compreso);
		// net:private per la GET / sui nomi e sugli IP candidati di origine,
		// presi dalla config o dagli ingressi. Una richiesta per IP, senza
		// tecniche di bypass.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate},
	}
}

func (edgeshield) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	o, err := valida(cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}
	nomi, oltre, err := leggiNomi(cfg, in.Data, o.MaxHost)
	if err != nil {
		return plugincontract.Output{}, err
	}
	origini, avvisiOr, oltreOr := leggiOrigini(cfg, in.Data, o.MaxOrigini)
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(err))
	}
	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	e := &esame{o: o, origini: origini, ris: nuovoRisolutore()}
	for _, a := range avvisiOr {
		e.avvisa("%s", a)
	}
	if oltre > 0 {
		e.incompleta(fmt.Sprintf("%d nomi oltre max_hosts non esaminati", oltre))
	}
	if oltreOr > 0 {
		e.incompleta(fmt.Sprintf("%d IP candidati oltre max_origins non provati", oltreOr))
	}
	iv, avvisi, err := caricaIntervalli(cctx, o.Offline)
	if err != nil {
		if ctx.Err() != nil {
			return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(ctx.Err()))
		}
		return plugincontract.Output{}, fmt.Errorf("elenchi dei provider non caricati: %s", pulisci(err))
	}
	e.iv = iv
	for _, a := range avvisi {
		e.avvisa("%s", a)
	}
	e.esegui(cctx, nomi)
	if ctx.Err() != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(ctx.Err()))
	}
	if cctx.Err() != nil {
		e.incompleta("tempo esaurito prima di finire gli esami")
	}
	return e.output(), nil
}

var Plugin plugincontract.Plugin = edgeshield{}

func main() { serve.Serve(Plugin) }
