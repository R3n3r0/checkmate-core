package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

func (danglingdns) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	nomi, avvisi, err := raccogliNomi(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	resolver := cfg.Resolver
	if resolver == "" {
		resolver = nameserverDiSistema(resolvConf)
		if resolver == "" {
			return plugincontract.Output{}, fmt.Errorf("nessun resolver di sistema trovato: indica resolver")
		}
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %v", err)
	}
	timeout := timeoutDefault
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	tq := timeoutQueryDef
	if cfg.QueryTimeoutMs > 0 {
		tq = time.Duration(cfg.QueryTimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	controlli := map[string]bool{}
	for _, c := range cfg.Checks {
		controlli[c] = true
	}
	completo := true
	if len(nomi) > cfg.MaxHosts {
		// I nomi oltre il limite non si guardano: con l'uscita findings l'host
		// ne chiuderebbe i finding aperti come se fossero corretti.
		avvisi = append(avvisi, fmt.Sprintf("%d nomi oltre max_hosts (%d) non controllati: i finding non vengono emessi", len(nomi)-cfg.MaxHosts, cfg.MaxHosts))
		nomi = nomi[:cfg.MaxHosts]
		completo = false
	}

	ricorsivo, autoritativo := nuoviInterrogatori(cfg.Resolver != "", tq)
	c := &controllore{
		resolver: resolver, ricorsivo: ricorsivo, autoritativo: autoritativo,
		http: netguard.Client(30 * time.Second), timeoutQuery: tq,
		controlli: controlli, porte: cfg.ProbePorts, maxRDAP: int64(cfg.MaxRDAP),
		reg: map[string]*voceReg{},
	}

	// Il controllo a guarda gli IP cloud fuori inventario: senza inventario
	// non si sa cosa e' "fuori", e non gira.
	var cloudArrivato bool
	if controlli["a"] {
		if v, ok := in.Data["cloud_assets"]; ok && v != nil {
			cloudArrivato = true
			c.assetCloud = map[netip.Addr]bool{}
			estrai(v, 0, func(s string) {
				if ip, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(s), "[]")); err == nil {
					c.assetCloud[ip.Unmap().WithZone("")] = true
				}
			})
			c.provider = map[string]bool{}
			for _, p := range cfg.CloudProviders {
				c.provider[p] = true
			}
			idx, avv, err := caricaCloud(ctx, cfg.CloudRangesOffline, cfg.CloudProviders)
			if err != nil {
				return plugincontract.Output{}, fmt.Errorf("elenchi cloud non disponibili: %v", err)
			}
			c.cloud = idx
			avvisi = append(avvisi, avv...)
		} else {
			delete(controlli, "a")
			completo = false
			avvisi = append(avvisi, "controllo a chiesto ma cloud_assets non e' arrivato: il controllo non gira e i finding non vengono emessi (togli a da checks se non colleghi l'inventario cloud)")
		}
	}
	if v, ok := in.Data["netblocks"]; ok && v != nil {
		estrai(v, 0, func(s string) {
			s = strings.TrimSpace(s)
			if p, err := netip.ParsePrefix(s); err == nil {
				c.reti = append(c.reti, p.Masked())
			} else if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
				ip = ip.Unmap().WithZone("")
				c.reti = append(c.reti, netip.PrefixFrom(ip, ip.BitLen()))
			}
		})
	}

	esiti := controllaTutti(ctx, c, nomi, cfg.Concurrency)

	righe := []riga{}
	findings := []plugincontract.Finding{}
	var errori []string
	for _, e := range esiti {
		righe = append(righe, e.Righe...)
		findings = append(findings, e.Finding...)
		errori = append(errori, e.Errori...)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Asset != findings[j].Asset {
			return findings[i].Asset < findings[j].Asset
		}
		return findings[i].Key < findings[j].Key
	})
	attivi := []string{}
	for _, x := range controlliNoti {
		if controlli[x] {
			attivi = append(attivi, x)
		}
	}
	res := map[string]any{
		"checked": len(esiti), "checks": attivi, "rows": righe, "findings": len(findings),
		"cloud_assets": cloudArrivato, "rdap_queries": c.rdapUsate.Load(), "warnings": avvisi,
	}
	if len(errori) > 0 {
		completo = false
		if len(errori) > 50 {
			errori = errori[:50]
		}
		res["errors"] = errori
		res["error"] = fmt.Sprintf("%d controlli non conclusi: i finding non vengono emessi", len(errori))
	}
	render, _ := json.Marshal(map[string]any{"rows": righe, "warnings": avvisi})
	dati := map[string]any{"result": res}
	if completo {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(findings)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

func controllaTutti(ctx context.Context, c *controllore, nomi []string, paralleli int) []esitoNome {
	esiti := make([]esitoNome, len(nomi))
	lavoro := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < paralleli && w < len(nomi); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range lavoro {
				esiti[i] = c.controlla(ctx, nomi[i])
			}
		}()
	}
	for i := range nomi {
		if ctx.Err() != nil {
			e := esitoNome{Host: nomi[i]}
			e.errore("all", "", fmt.Errorf("tempo scaduto prima del controllo"))
			esiti[i] = e
			continue
		}
		lavoro <- i
	}
	close(lavoro)
	wg.Wait()
	return esiti
}
