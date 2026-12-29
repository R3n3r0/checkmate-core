package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

func (webscreenshot) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	o, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	urls, err := raccogliURL(o, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	// Senza il proxy netguard Chromium farebbe rete da se', senza nessun
	// controllo sulle destinazioni: il plugin non parte.
	if in.Proxy == "" {
		return plugincontract.Output{}, fmt.Errorf("web-screenshot richiede il proxy netguard dell'host (PLUGIN_NETGUARD_PROXY non deve essere 0): senza, Chromium aggirerebbe netguard")
	}
	if err := netguard.ValidaURLProxy(in.Proxy); err != nil {
		return plugincontract.Output{}, err
	}
	host, utente, token, err := credenzialiProxy(in.Proxy)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if mb, ok := memoriaMB(); ok && mb < minMemoriaMB {
		return plugincontract.Output{}, fmt.Errorf("Chromium ha bisogno di almeno %d MiB di memoria per processo, il plugin ne ha %d: alza PLUGIN_MEMORY_MB (l'immagine Docker usa 2048)", minMemoriaMB, mb)
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()

	b, err := avviaBrowser(ctx, opzioniBrowser{proxyHost: host, larghezza: o.larghezza, altezza: o.altezza})
	if err != nil {
		return plugincontract.Output{}, oscura(err, in.Proxy, token)
	}
	defer b.chiudi()

	righe := []map[string]any{}
	immagini := []map[string]any{}
	var avvisi []string
	riuscite, fallite, bloccate, totale := 0, 0, 0, 0
	for _, u := range urls {
		if ctx.Err() != nil {
			avvisi = append(avvisi, "tempo esaurito: alcune URL non sono state fotografate")
			break
		}
		e, err := fotografa(ctx, b.conn, o, u, utente, token)
		if err != nil {
			if b.conn.Chiuso() {
				return plugincontract.Output{}, fmt.Errorf("Chromium si è chiuso (%v): memoria o processi insufficienti? %s", oscura(err, in.Proxy, token), tronca(b.stderr(), 200))
			}
			return plugincontract.Output{}, oscura(err, in.Proxy, token)
		}
		bloccate += e.bloccate
		riga := map[string]any{"url": e.url, "final_url": e.finale, "requests": e.richieste, "blocked": e.bloccate}
		if e.status > 0 {
			riga["status"] = e.status
		}
		if e.titolo != "" {
			riga["title"] = e.titolo
		}
		if len(e.avvisi) > 0 {
			riga["warnings"] = e.avvisi
		}
		if e.immagine != nil && totale+len(e.immagine) > maxTotale {
			e.errore = fmt.Sprintf("immagine non tenuta: oltre %d MiB di immagini per esecuzione", maxTotale>>20)
			e.immagine = nil
		}
		if e.errore != "" {
			fallite++
			riga["error"] = oscuraTesto(e.errore, in.Proxy, token)
		} else {
			riuscite++
			totale += len(e.immagine)
			sum := sha256.Sum256(e.immagine)
			riga["sha256"] = hex.EncodeToString(sum[:])
			riga["bytes"] = len(e.immagine)
			immagini = append(immagini, map[string]any{
				"url": e.url, "final_url": e.finale, "title": e.titolo, "status": e.status,
				"content_type": "image/" + o.formato, "base64": base64.StdEncoding.EncodeToString(e.immagine),
			})
		}
		righe = append(righe, riga)
	}
	sommario := map[string]any{
		"urls": len(urls), "captured": riuscite, "failed": fallite, "blocked_requests": bloccate,
		"bytes": totale, "javascript": o.js, "netguard_proxy": true,
	}
	if len(avvisi) > 0 {
		sommario["warnings"] = avvisi
	}
	render, _ := json.Marshal(map[string]any{"rows": righe, "images": immagini})
	return plugincontract.Output{Data: map[string]any{"result": righe, "summary": sommario}, Render: render}, nil
}

// oscura toglie la URL del proxy e il token da un errore: non devono finire
// nello storico dei run.
func oscura(err error, segreti ...string) error {
	return fmt.Errorf("%s", oscuraTesto(err.Error(), segreti...))
}

func oscuraTesto(s string, segreti ...string) string {
	for _, x := range segreti {
		if len(x) >= 4 {
			s = strings.ReplaceAll(s, x, "***")
		}
	}
	return s
}

func tronca(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
