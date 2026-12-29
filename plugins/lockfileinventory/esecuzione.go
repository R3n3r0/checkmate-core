package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"unicode"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
	"go-va-continous-scanner/plugins/lockfilekit"
	"go-va-continous-scanner/plugins/netguard"
)

func (lockfileInventory) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	imp, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	sorgenti, err := raccogliSorgenti(imp, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if len(sorgenti) == 0 {
		return plugincontract.Output{}, fmt.Errorf("nessun lockfile: indica urls, paths o text, o collega la porta files")
	}
	ctx, cancel := context.WithTimeout(ctx, imp.timeout)
	defer cancel()
	hc := netguard.Client(0)
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// Un redirect da https a http esporrebbe il file (e chi lo chiede)
		// in chiaro.
		if req.URL.Scheme != "https" && !imp.PermettiHTTP {
			return fmt.Errorf("redirect verso http rifiutato")
		}
		return netguard.LimitaRedirect(req, via)
	}

	var (
		pacchetti  []Pacchetto
		irrisolte  []nonRisolta
		nIrrisolte int
		file       []map[string]any
		visti      = map[string]int{}
		perEco     = map[string]int{}
		totale     int
		sviluppo   int
	)
	for _, s := range sorgenti {
		if err := ctx.Err(); err != nil {
			return plugincontract.Output{}, fmt.Errorf("tempo scaduto prima di leggere %s", s.etichetta)
		}
		b := s.testo
		switch {
		case s.url != nil:
			if b, err = scarica(ctx, hc, s.url, imp.maxByte); err != nil {
				return plugincontract.Output{}, fmt.Errorf("%s: %v", s.etichetta, err)
			}
		case s.percorso != "":
			if b, err = leggiMontato(imp.MountDir, s.percorso, imp.maxByte); err != nil {
				return plugincontract.Output{}, fmt.Errorf("%s: %v", s.etichetta, err)
			}
		}
		if len(b) > imp.maxByte {
			return plugincontract.Output{}, fmt.Errorf("%s: oltre max_file_bytes (%d byte)", s.etichetta, imp.maxByte)
		}
		if totale += len(b); totale > maxTotale {
			return plugincontract.Output{}, fmt.Errorf("file letti oltre %d MiB in tutto", maxTotale>>20)
		}
		// Una pagina d'errore servita con 200 (un "soft 404") non e' un
		// lockfile, anche se la URL ne ha il nome.
		if t := strings.ToLower(strings.TrimSpace(string(b[:min(len(b), 256)]))); strings.HasPrefix(t, "<!doctype html") || strings.HasPrefix(t, "<html") {
			return plugincontract.Output{}, fmt.Errorf("%s: risposta HTML, non un lockfile", s.etichetta)
		}
		formato := imp.formato
		if formato == "" {
			if formato = lockfilekit.FormatoDaNome(s.nome); formato == "" {
				formato = lockfilekit.FormatoDaContenuto(b)
			}
		}
		if formato == "" {
			return plugincontract.Output{}, fmt.Errorf("%s: formato non riconosciuto (indica filename o format)", s.etichetta)
		}
		dip, err := lockfilekit.Interpreta(formato, b)
		if err != nil {
			return plugincontract.Output{}, fmt.Errorf("%s: %v", s.etichetta, err)
		}
		asset := imp.Asset
		if asset == "" && s.url != nil {
			asset = assetDaURL(s.url)
		}
		if asset == "" {
			return plugincontract.Output{}, fmt.Errorf("%s: indica asset, il nome dell'applicazione (per i file letti da mount_dir o dalla config)", s.etichetta)
		}
		origine := s.origine
		if imp.origine != "" {
			origine = imp.origine
		}
		eco := lockfilekit.EcosistemaFormato[formato]
		letti := 0
		// Ordine stabile: i lockfile JSON arrivano come mappe.
		sort.SliceStable(dip, func(i, j int) bool {
			if dip[i].Nome != dip[j].Nome {
				return dip[i].Nome < dip[j].Nome
			}
			return dip[i].Versione < dip[j].Versione
		})
		for _, d := range dip {
			if d.Dev && !imp.includiDev {
				sviluppo++
				continue
			}
			d.Nome, d.Versione = strings.TrimSpace(d.Nome), strings.TrimSpace(d.Versione)
			if eco == "Go" {
				// Il database Go di OSV ha le versioni senza la "v".
				d.Versione = strings.TrimPrefix(d.Versione, "v")
			}
			switch {
			case d.NonRisolta == "" && (d.Nome == "" || len(d.Nome) > maxNome || strings.ContainsFunc(d.Nome, unicode.IsControl)):
				d.NonRisolta = "nome mancante o non valido"
			case d.NonRisolta == "" && (d.Versione == "" || len(d.Versione) > maxVersione || strings.ContainsFunc(d.Versione, unicode.IsControl)):
				d.NonRisolta = "versione mancante o non valida"
			}
			if d.NonRisolta != "" {
				nIrrisolte++
				if len(irrisolte) < maxNonRisolte {
					irrisolte = append(irrisolte, nonRisolta{Nome: consegna.Tronca(consegna.Pulisci(d.Nome), 120), Versione: consegna.Tronca(consegna.Pulisci(d.Versione), 60), File: s.etichetta, Motivo: d.NonRisolta})
				}
				continue
			}
			k := asset + "\x00" + eco + "\x00" + d.Nome + "\x00" + d.Versione
			if i, ok := visti[k]; ok {
				// Lo stesso pacchetto in due file: basta che uno lo usi a runtime.
				pacchetti[i].Dev = pacchetti[i].Dev && d.Dev
				continue
			}
			if len(pacchetti) >= imp.maxPacch {
				return plugincontract.Output{}, fmt.Errorf("piu' di %d pacchetti: alza max_packages (al massimo %d)", imp.maxPacch, maxPacchettiMassimo)
			}
			visti[k] = len(pacchetti)
			pacchetti = append(pacchetti, Pacchetto{
				Asset: asset, Nome: d.Nome, Versione: d.Versione, Ecosistema: eco, Purl: lockfilekit.Purl(eco, d.Nome, d.Versione),
				File: s.etichetta, Origine: origine, Dev: d.Dev,
			})
			perEco[eco]++
			letti++
		}
		file = append(file, map[string]any{"file": s.etichetta, "format": formato, "ecosystem": eco, "origin": origine, "asset": asset, "packages": letti, "entries": len(dip)})
	}

	righe := make([]map[string]any, 0, len(pacchetti))
	elenco := make([]any, 0, len(pacchetti))
	assetUnico := ""
	for i, p := range pacchetti {
		if i == 0 {
			assetUnico = p.Asset
		} else if p.Asset != assetUnico {
			assetUnico = ""
		}
		righe = append(righe, map[string]any{"ecosystem": p.Ecosistema, "name": p.Nome, "version": p.Versione, "origin": p.Origine, "file": p.File, "dev": p.Dev})
		r := map[string]any{"asset": p.Asset, "name": p.Nome, "version": p.Versione, "ecosystem": p.Ecosistema, "purl": p.Purl, "file": p.File, "origin": p.Origine}
		if p.Dev {
			r["dev"] = true
		}
		elenco = append(elenco, r)
	}
	if len(pacchetti) > 0 && assetUnico == "" {
		assetUnico = pacchetti[0].Asset
	}
	var avvisi []string
	if len(pacchetti) == 0 {
		avvisi = append(avvisi, "nessun pacchetto con versione risolta: osv-lookup non avra' nulla da interrogare")
	}
	if nIrrisolte > len(irrisolte) {
		avvisi = append(avvisi, fmt.Sprintf("altre %d dipendenze non risolte non elencate", nIrrisolte-len(irrisolte)))
	}
	sommario := map[string]any{
		"files": file, "packages": len(pacchetti), "ecosystems": perEco,
		"unresolved_count": nIrrisolte, "unresolved": irrisolte, "dev_skipped": sviluppo, "warnings": avvisi,
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	pk := map[string]any{"source": "lockfile", "packages": elenco}
	if assetUnico != "" {
		pk["asset"] = assetUnico
	}
	return plugincontract.Output{
		Data:   map[string]any{"packages": pk, "summary": sommario},
		Render: render,
	}, nil
}
