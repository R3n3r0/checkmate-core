package main

import (
	"context"
	"errors"
	"fmt"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

var titoli = map[string]string{
	"urlhaus":    "%s distribuisce malware secondo URLhaus",
	"threatfox":  "%s compare tra gli IOC di ThreatFox",
	"otx":        "%s compare negli indicatori di AlienVault OTX",
	"abuseipdb":  "%s ha segnalazioni di abuso su AbuseIPDB",
	"virustotal": "%s e' segnalato come malevolo su VirusTotal",
}

var dettagli = map[string]string{
	"urlhaus":    "URLhaus (abuse.ch) ha osservato URL di distribuzione di malware su questo host: %s. Se l'asset e' dell'organizzazione e' probabilmente compromesso: isolarlo, cercare i file serviti e la via d'ingresso.",
	"threatfox":  "ThreatFox (abuse.ch) elenca questo asset come indicatore di compromissione: %s. Un C&C o un punto di payload delivery su un asset proprio indica una compromissione.",
	"otx":        "L'indicatore compare in pulse di AlienVault OTX (%s). Le pulse sono contributi della comunita': verificarne l'affidabilita' prima di agire.",
	"abuseipdb":  "AbuseIPDB riporta segnalazioni di abuso partite da questo IP (%s): scansioni, tentativi di accesso, spam o attacchi verso altri sistemi. Se l'IP e' dell'organizzazione, cercare il processo o l'host che genera il traffico; se e' un NAT o un egress condiviso, guardare i log del firewall.",
	"virustotal": "Su VirusTotal %s. Un verdetto di piu' motori su un asset proprio indica di solito malware ospitato, phishing o un dominio compromesso: verificare i contenuti serviti e la via d'ingresso.",
}

func (threatintel) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	o, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	ing, err := enrich.LeggiFindings(in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if !ing.Presente && in.Data[enrich.PortaAsset] == nil {
		return plugincontract.Output{}, fmt.Errorf("nessun asset in ingresso: collega la porta assets o findings")
	}
	racc, err := enrich.RaccogliAsset(in.Data, ing.Findings, o.max)
	if err != nil {
		return plugincontract.Output{}, err
	}
	f, err := nuoveFonti(o)
	if err != nil {
		return plugincontract.Output{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()

	type sonda struct {
		nome string
		fn   func(context.Context, enrich.Asset) (Osservazione, error)
	}
	var sonde []sonda
	if o.urlhaus {
		sonde = append(sonde, sonda{"urlhaus", f.URLhaus})
	}
	if o.threatfox {
		sonde = append(sonde, sonda{"threatfox", f.ThreatFox})
	}
	if o.otx {
		sonde = append(sonde, sonda{"otx", f.OTX})
	}
	if o.abuseipdb {
		sonde = append(sonde, sonda{"abuseipdb", f.AbuseIPDB})
	}
	if o.vt {
		sonde = append(sonde, sonda{"virustotal", f.VirusTotal})
	}

	completo := true
	var avvisi, saltati []string
	righe := []map[string]any{}
	var propri enrich.Insieme
	fermo := false
	for _, a := range racc.Asset {
		if a.IP.IsValid() && !enrich.Pubblico(a.IP) {
			saltati = append(saltati, a.Nome+": indirizzo non pubblico")
			continue
		}
		for _, s := range sonde {
			riga := map[string]any{"asset": a.Nome, "source": s.nome}
			if s.nome == "abuseipdb" && !a.IP.IsValid() {
				// AbuseIPDB conosce solo IP: un dominio non e' un controllo
				// mancato, e' fuori dal perimetro della fonte.
				riga["status"] = "not-applicable"
				righe = append(righe, riga)
				continue
			}
			if fermo {
				riga["status"] = "not-checked"
				righe = append(righe, riga)
				continue
			}
			oss, err := s.fn(ctx, a)
			switch {
			case err != nil:
				completo = false
				avvisi = append(avvisi, fmt.Sprintf("%s: %v", a.Nome, err))
				riga["status"] = "error"
				if ctx.Err() != nil || errors.Is(err, enrich.ErrTempo) {
					fermo = true
				}
			case oss.Trovato:
				riga["status"] = "listed"
				riga["severity"] = string(oss.Gravita)
				riga["summary"] = oss.Sintesi
				propri.Aggiungi(finding(a, oss))
			default:
				riga["status"] = "clean"
			}
			righe = append(righe, riga)
		}
	}
	if fermo {
		avvisi = append(avvisi, "tempo esaurito: alcuni asset non sono stati controllati")
	}

	toccati := append([]plugincontract.Finding(nil), propri.Lista()...)
	var tutti enrich.Insieme
	for _, x := range ing.Findings {
		tutti.Aggiungi(x)
	}
	for _, x := range toccati {
		tutti.Aggiungi(x)
	}
	lista := tutti.Lista()
	if lista == nil {
		lista = []plugincontract.Finding{}
	}
	enrich.Ordina(lista)
	enrich.Ordina(toccati)

	var nomiFonti []string
	for _, s := range sonde {
		nomiFonti = append(nomiFonti, s.nome)
	}
	sommario := map[string]any{
		"assets": len(racc.Asset), "invalid": racc.NonValidi, "skipped": saltati, "sources": nomiFonti,
		"requests": f.richieste, "listed": len(toccati), "source_ok": completo,
	}
	if len(avvisi) > 0 {
		sommario["warnings"] = avvisi
	}
	dati := map[string]any{enrich.PortaRisultato: righe, enrich.PortaSommario: sommario}
	enrich.Emetti(dati, ing, lista, toccati, true, completo)
	return plugincontract.Output{Data: dati, Render: enrich.Render(righe)}, nil
}

func finding(a enrich.Asset, o Osservazione) plugincontract.Finding {
	tipo := "domain"
	if a.IP.IsValid() {
		tipo = "ip"
	}
	f := plugincontract.Finding{
		Asset: a.Nome, Kind: kind, Key: o.Fonte + "/" + tipo, Severity: o.Gravita,
		Title:      fmt.Sprintf(titoli[o.Fonte], a.Nome),
		Detail:     fmt.Sprintf(dettagli[o.Fonte], o.Sintesi),
		Evidence:   o.Evidence,
		References: o.Rif,
	}
	f.Normalize()
	return f
}
