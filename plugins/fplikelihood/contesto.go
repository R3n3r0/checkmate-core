package main

import (
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"strings"
)

// --- risoluzione ----------------------------------------------------------

// Contesto e' cio' che si sa dell'host e del pacchetto di un finding.
type Contesto struct {
	Distro        Distro
	OrigineDistro string
	// Pacchetti: i nomi sorgente candidati, dal piu' affidabile.
	Pacchetti        []string
	OriginePacchetto string
	// Installata e' la versione installata, vuota se ignota.
	Installata      string
	OrigineVersione string
	// Note spiegano scelte e conflitti.
	Note []string
}

// opzioniContesto sono le parti della config che servono qui.
type opzioniContesto struct {
	assets   []regolaAsset
	prodotti map[string]string
	banner   bool
}

type regolaAsset struct {
	Pattern string
	Distro  Distro
}

// distroConfig sceglie la regola assets piu' specifica per l'asset o l'host.
func distroConfig(o opzioniContesto, asset string) (Distro, bool) {
	h := findingkit.Host(asset)
	scelta, spec := Distro{}, -1
	for _, r := range o.assets {
		if !findingkit.Glob(r.Pattern, asset) && !findingkit.Glob(r.Pattern, h) {
			continue
		}
		if s := findingkit.Specificita(r.Pattern); s > spec {
			scelta, spec = r.Distro, s
		}
	}
	return scelta, spec >= 0
}

// Risolvi costruisce il contesto di un finding.
func Risolvi(o opzioniContesto, f plugincontract.Finding, inv Inventario, srv Servizi) Contesto {
	var c Contesto
	h := findingkit.Host(f.Asset)
	hi := inv[h]
	ev := f.Evidence

	// 1. Evidenze del finding: package-vuln di osv-lookup e container-scan.
	if pk := findingkit.Testo(ev["package"]); pk != "" {
		eco := findingkit.Testo(ev["ecosystem"])
		if eco == "" && f.Kind == "package-vuln" {
			eco, _, _ = strings.Cut(f.Key, "/")
		}
		if d := DistroDaEcosistema(eco); !d.Vuota() {
			c.Distro, c.OrigineDistro = d, origineEvidenza
			nome := pk
			if hi != nil {
				if s, ok := hi.Binari[pk]; ok {
					nome = s
				}
			}
			c.Pacchetti, c.OriginePacchetto = []string{nome}, origineEvidenza
			if v := findingkit.Testo(ev["version"]); v != "" {
				c.Installata, c.OrigineVersione = v, origineEvidenza
			}
		} else if eco != "" {
			c.Note = append(c.Note, "ecosistema "+findingkit.Tronca(eco, 40)+" non è una distribuzione supportata")
			return c
		}
	}

	// 2. Distribuzione: inventario, poi config.
	if c.Distro.Vuota() && hi != nil && !hi.Distro.Vuota() {
		c.Distro, c.OrigineDistro = hi.Distro, hi.OrigineDistro
	}
	dc, conConfig := distroConfig(o, f.Asset)
	if conConfig {
		switch {
		case c.Distro.Vuota():
			c.Distro, c.OrigineDistro = dc, origineConfig
		case c.Distro.Famiglia != dc.Famiglia:
			c.Note = append(c.Note, fmt.Sprintf("la config indica %s ma %s dice %s: vale %s", dc, c.OrigineDistro, c.Distro, c.OrigineDistro))
		case c.Distro.Release == "" && dc.Release != "":
			c.Distro.Release = dc.Release
		}
	}

	// 3. Banner del servizio sulla stessa porta, o nelle evidenze.
	porta := findingkit.Porta(f)
	var testi []string
	var prodottiServizio []string
	for _, s := range srv[h] {
		if porta > 0 && s.Porta == porta {
			testi = append(testi, s.Testo)
			if s.Prodotto != "" {
				prodottiServizio = append(prodottiServizio, s.Prodotto)
			}
		}
	}
	for _, k := range []string{"banner", "version", "product_version"} {
		if s := findingkit.Testo(ev[k]); s != "" {
			testi = append(testi, s)
		}
	}
	if p := findingkit.Testo(ev["product"]); p != "" {
		prodottiServizio = append(prodottiServizio, p)
	}
	var dBanner Distro
	var vBanner string
	if o.banner {
		for _, t := range testi {
			if d, v, ok := IndizioBanner(t); ok {
				dBanner, vBanner = d, v
				break
			}
		}
	}
	if !dBanner.Vuota() {
		switch {
		case c.Distro.Vuota():
			c.Distro, c.OrigineDistro = dBanner, origineBanner
		case c.Distro.Famiglia != dBanner.Famiglia:
			c.Note = append(c.Note, fmt.Sprintf("il banner indica %s ma vale %s (%s)", dBanner.Famiglia, c.Distro, c.OrigineDistro))
			vBanner = ""
		case c.Distro.Release == "" && dBanner.Release != "":
			c.Distro.Release = dBanner.Release
		}
	}

	// 4. Pacchetto, se le evidenze non lo davano: CPE, prodotto del servizio,
	// tabella e config products.
	if len(c.Pacchetti) == 0 && !c.Distro.Vuota() {
		var chiavi []string
		for _, cp := range cpeDi(ev) {
			if k := prodottoCPE(cp); k != "" {
				chiavi = append(chiavi, k)
			}
		}
		for _, p := range prodottiServizio {
			p = strings.ToLower(strings.TrimSpace(p))
			chiavi = append(chiavi, p)
			if k, ok := nomiNmap[p]; ok {
				chiavi = append(chiavi, k)
			}
		}
		for _, k := range chiavi {
			nome := ""
			if n, ok := o.prodotti[k]; ok {
				nome = n
			} else if s, ok := pacchettiProdotto[k]; ok {
				nome = s.deb
				if c.Distro.Famiglia == famRedHat {
					nome = s.rh
				}
			}
			if nome != "" && !contiene(c.Pacchetti, nome) {
				c.Pacchetti = append(c.Pacchetti, nome)
			}
		}
		if len(c.Pacchetti) > 0 {
			c.OriginePacchetto = "product"
		}
	}

	// 5. Versione installata: inventario, poi banner.
	if c.Installata == "" && hi != nil {
		for _, p := range c.Pacchetti {
			if v, ok := hi.Sorgenti[p]; ok {
				c.Installata, c.OrigineVersione = v, origineInventario
				// Il pacchetto dell'inventario e' quello certo: va in testa.
				c.Pacchetti = append([]string{p}, senza(c.Pacchetti, p)...)
				break
			}
		}
	}
	if c.Installata == "" && vBanner != "" {
		c.Installata, c.OrigineVersione = vBanner, origineBanner
	}
	return c
}
