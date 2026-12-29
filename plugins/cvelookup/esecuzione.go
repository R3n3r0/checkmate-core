package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
)

func (cvelookup) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	chiave, err := chiaveAPI(cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}
	racc, err := Raccogli(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	client, err := nuovoClientNVD(chiave)
	if err != nil {
		return plugincontract.Output{}, err
	}

	timeout := timeoutMassimo
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var avvisi []string
	da := racc.Ordine
	if len(da) > cfg.MaxCPE {
		avvisi = append(avvisi, fmt.Sprintf("%d CPE oltre il limite di %d non interrogati", len(da)-cfg.MaxCPE, cfg.MaxCPE))
		da = da[:cfg.MaxCPE]
	}

	var fs []plugincontract.Finding
	var righe []map[string]any
	interrogati, riusciti := 0, 0
	for i, cpe := range da {
		interrogati++
		risp, err := client.cerca(ctx, cpe, cfg.Match, cfg.PerCPE)
		if err != nil {
			avvisi = append(avvisi, fmt.Sprintf("%s: %v", cpe, err))
			if errors.Is(err, errLimiteNVD) || errors.Is(err, errTempo) || ctx.Err() != nil {
				if resto := len(da) - i - 1; resto > 0 {
					avvisi = append(avvisi, fmt.Sprintf("%d CPE non interrogati", resto))
				}
				break
			}
			continue
		}
		riusciti++
		if risp.TotalResults > len(risp.Vulnerabilities) {
			avvisi = append(avvisi, fmt.Sprintf("%s: lette %d CVE su %d (alza results_per_cpe)", cpe, len(risp.Vulnerabilities), risp.TotalResults))
		}
		for _, v := range risp.Vulnerabilities {
			for _, o := range racc.Bersagli[cpe] {
				f, riga := finding(v.CVE, cpe, o)
				if f.Normalize() {
					fs = append(fs, f)
					righe = append(righe, riga)
				}
			}
		}
	}
	if interrogati > 0 && riusciti == 0 {
		return plugincontract.Output{}, fmt.Errorf("nessuna interrogazione a NVD riuscita: %s", strings.Join(avvisi, "; "))
	}
	fs, righe = deduplica(fs, righe)

	sommario := map[string]any{
		"queried": interrogati, "succeeded": riusciti, "cpes": da,
		"skipped": racc.Saltati, "warnings": avvisi, "cves": len(fs), "match": cfg.Match,
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	return plugincontract.Output{
		Data: map[string]any{
			"cves":                      righe,
			"summary":                   sommario,
			plugincontract.FindingsPort: plugincontract.FindingsData(fs),
		},
		Render: render,
	}, nil
}
