package main

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/xform"
)

func (r *Raccolta) riga(riga any, host string, i int) error {
	dove := "in configurazione"
	if i >= 0 {
		dove = fmt.Sprintf("alla riga %d", i+1)
	}
	switch t := riga.(type) {
	case string:
		c, err := ParseCPE(t)
		if err != nil {
			return fmt.Errorf("CPE %s non valido: %v", dove, err)
		}
		if host == "" {
			return fmt.Errorf("asset mancante per il CPE %s: indica host in configurazione", dove)
		}
		c = c.Normalizza()
		if !c.ConVersione() {
			r.Saltati = append(r.Saltati, c.String()+": senza versione")
			return nil
		}
		r.aggiungi(c, obiettivo{Asset: host, Prodotto: umano(c[cProduct]), Versione: umano(c[cVersion])})
	case map[string]any:
		o := obiettivo{Asset: host, Protocollo: stringa(t["protocol"])}
		for _, k := range []string{"host", "asset", "ip"} {
			if h := strings.TrimSpace(stringa(t[k])); h != "" {
				o.Asset = h
				break
			}
		}
		if o.Asset == "" {
			return fmt.Errorf("asset mancante %s: indica host in configurazione o collega il result di nmap-scan", dove)
		}
		if p, ok := t["port"].(float64); ok && p > 0 && p < 65536 {
			o.Porta = int(p)
		}
		o.Prodotto = strings.TrimSpace(stringa(t["product"]))
		versione := versioneTesto(stringa(t["version"]))
		o.Versione = versione

		var cpes []string
		switch c := t["cpe"].(type) {
		case string:
			cpes = []string{c}
		case []any:
			for _, x := range c {
				cpes = append(cpes, stringa(x))
			}
		}
		usati := 0
		for _, s := range cpes {
			c, err := ParseCPE(s)
			if err != nil {
				continue
			}
			// nmap a volte mette il CPE senza versione e la versione nella
			// riga: la si riporta nel CPE, ma solo per le applicazioni.
			if !c.ConVersione() && c[cPart] == "a" && versione != "" {
				if v, err := da22(versione); err == nil {
					c[cVersion] = v
				}
			}
			c = c.Normalizza()
			if !c.ConVersione() {
				continue
			}
			if o.Prodotto == "" {
				o.Prodotto = umano(c[cProduct])
			}
			if o.Versione == "" {
				o.Versione = umano(c[cVersion])
			}
			r.aggiungi(c, o)
			usati++
		}
		if usati == 0 {
			if c, ok := cpeDaProdotto(o.Prodotto, versione); ok {
				r.aggiungi(c.Normalizza(), o)
				return nil
			}
			descr := strings.TrimSpace(o.Prodotto + " " + versione)
			if descr == "" {
				descr = "servizio senza prodotto"
			}
			if o.Porta > 0 {
				descr = fmt.Sprintf("%s:%d %s", o.Asset, o.Porta, descr)
			}
			r.Saltati = append(r.Saltati, descr+": nessun CPE con versione")
		}
	default:
		return fmt.Errorf("riga %s non riconosciuta: attesi un CPE o un servizio di nmap-scan", dove)
	}
	return nil
}

func stringa(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return ""
	}
	return xform.ToString(v)
}

// umano toglie gli escape del 2.3 e i trattini bassi per i titoli.
func umano(s string) string {
	s = strings.ReplaceAll(s, "\\", "")
	return strings.ReplaceAll(s, "_", " ")
}
