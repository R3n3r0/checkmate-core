// subdomains enumera in modo passivo i sottodomini di un dominio dai log di
// Certificate Transparency, interrogando crt.sh: ogni certificato pubblico
// emesso per un nome lo rende noto, anche se quel nome non e' in nessun DNS
// pubblico. Al bersaglio non arriva nessun pacchetto (salvo la risoluzione
// DNS facoltativa).
//
// I nomi trovati escono come Items: i nodi a valle (nmap-scan, ssh-audit,
// reach) girano una volta per sottodominio.
//
// La richiesta a crt.sh passa da netguard.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

func (subdomains) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	dominio, err := risolviDominio(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	timeout := timeoutDefault
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	trovati := map[string]*Sottodominio{}
	troncato, err := interroga(ctx, dominio, cfg.ExcludeExpired, func(v voceCrtSh) {
		// Lo stesso nome compare spesso sia in common_name sia in name_value:
		// un certificato conta una volta per nome.
		nelCert := map[string]bool{}
		for _, n := range strings.Split(v.NameValue+"\n"+v.Common, "\n") {
			n = strings.TrimPrefix(strings.TrimSpace(n), "*.")
			nome, ok := NormalizzaNome(n)
			if !ok || (nome != dominio && !strings.HasSuffix(nome, "."+dominio)) || nelCert[nome] {
				continue
			}
			nelCert[nome] = true
			s := trovati[nome]
			if s == nil {
				// Un tetto anche qui: la mappa non deve crescere oltre quanto
				// si potra' mai restituire, piu' un margine per l'ordinamento.
				if len(trovati) >= maxRisultatiMassimo*10 {
					continue
				}
				s = &Sottodominio{Nome: nome}
				trovati[nome] = s
			}
			s.Certificati++
			if v.NotBefore != "" && (s.PrimoVisto == "" || v.NotBefore < s.PrimoVisto) {
				s.PrimoVisto = v.NotBefore
			}
			if v.NotAfter != "" && v.NotAfter > s.UltimaScad {
				s.UltimaScad = v.NotAfter
				s.Emittente = v.Issuer
			}
		}
	})
	if err != nil {
		return plugincontract.Output{}, err
	}

	var avvisi []string
	if troncato {
		avvisi = append(avvisi, fmt.Sprintf("risposta di crt.sh oltre %d MiB: elenco parziale", maxRispostaCrtSh>>20))
	}
	nomi := make([]string, 0, len(trovati))
	for n := range trovati {
		nomi = append(nomi, n)
	}
	sort.Strings(nomi)
	if len(nomi) > cfg.MaxResults {
		avvisi = append(avvisi, fmt.Sprintf("%d sottodomini oltre il limite di %d scartati", len(nomi)-cfg.MaxResults, cfg.MaxResults))
		nomi = nomi[:cfg.MaxResults]
	}
	elenco := make([]*Sottodominio, len(nomi))
	for i, n := range nomi {
		elenco[i] = trovati[n]
	}

	if cfg.Resolve {
		risolviTutti(ctx, elenco, cfg.Concurrency)
	}

	righe := make([]map[string]any, 0, len(elenco))
	fs := make([]plugincontract.Finding, 0, len(elenco))
	items := make([]any, 0, len(elenco))
	for _, s := range elenco {
		riga := map[string]any{
			"name": s.Nome, "certificates": s.Certificati,
			"first_seen": s.PrimoVisto, "last_not_after": s.UltimaScad, "issuer": s.Emittente,
		}
		ev := map[string]any{
			"source": "crt.sh", "certificates": s.Certificati,
			"first_seen": s.PrimoVisto, "last_not_after": s.UltimaScad,
		}
		if s.Risolto != nil {
			riga["resolved"], riga["addresses"] = *s.Risolto, s.Indirizzi
			ev["resolved"], ev["addresses"] = *s.Risolto, s.Indirizzi
		}
		righe = append(righe, riga)
		items = append(items, s.Nome)
		fs = append(fs, plugincontract.Finding{
			Asset: dominio, Kind: "subdomain", Key: s.Nome, Severity: plugincontract.SeverityInfo,
			Title:      "Sottodominio " + s.Nome,
			Detail:     "Nome presente nei log di Certificate Transparency: verificare che sia un servizio noto e gestito.",
			Evidence:   ev,
			References: []string{"https://crt.sh/?q=" + url.QueryEscape(s.Nome)},
		})
	}

	render, _ := json.Marshal(map[string]any{"rows": righe, "warnings": avvisi})
	out := plugincontract.Output{
		Data: map[string]any{
			"subdomains":                righe,
			"count":                     len(righe),
			"domain":                    dominio,
			"warnings":                  avvisi,
			plugincontract.FindingsPort: plugincontract.FindingsData(fs),
		},
		Render: render,
	}
	if cfg.Iterate == nil || *cfg.Iterate {
		out.Items, out.ItemsPort = items, "subdomain"
	}
	return out, nil
}

func main() { serve.Serve(subdomains{}) }
