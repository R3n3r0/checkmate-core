package main

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/cloudranges"
)

// voce e' un asset consolidato.
type voce struct {
	candidato
	Sorgenti map[string]bool
	Dentro   bool
	Motivo   string
	Cloud    []cloudranges.Etichetta
	// Inventario: nil = nessun inventario collegato.
	Inventario *bool
}

func (v *voce) sorgenti() []string {
	out := make([]string, 0, len(v.Sorgenti))
	for s := range v.Sorgenti {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func (v *voce) provider() []string {
	var out []string
	for _, e := range v.Cloud {
		out = append(out, e.Provider)
	}
	return out
}

func (v *voce) testoCloud() string {
	if len(v.Cloud) == 0 {
		return ""
	}
	e := v.Cloud[0]
	parti := []string{e.Provider}
	if e.Servizio != "" {
		parti = append(parti, e.Servizio)
	}
	if e.Regione != "" {
		parti = append(parti, e.Regione)
	}
	return strings.Join(parti, "/")
}

func (v *voce) mappa() map[string]any {
	m := map[string]any{"value": v.Valore, "type": v.Tipo, "host": v.Host, "sources": v.sorgenti()}
	if len(v.Cloud) > 0 {
		m["cloud"] = v.Cloud
	}
	if v.Inventario != nil {
		m["in_inventory"] = *v.Inventario
	}
	if !v.Dentro {
		m["reason"] = v.Motivo
	}
	return m
}

func riga(v *voce, scope string) map[string]any {
	inventario := ""
	if v.Inventario != nil {
		inventario = "no"
		if *v.Inventario {
			inventario = "yes"
		}
	}
	return map[string]any{
		"value": v.Valore, "type": v.Tipo, "scope": scope, "reason": v.Motivo,
		"sources": strings.Join(v.sorgenti(), ", "), "cloud": v.testoCloud(), "inventory": inventario,
	}
}

func findingOmbra(v *voce, sev plugincontract.Severity) (plugincontract.Finding, bool) {
	key := "name/" + v.Host
	tipo := "nome"
	if v.IP.IsValid() {
		key, tipo = "ip/"+v.Host, "IP"
	}
	ev := map[string]any{"sources": v.sorgenti(), "type": v.Tipo}
	if len(v.Cloud) > 0 {
		ev["cloud"] = v.Cloud
	}
	f := plugincontract.Finding{
		Asset: v.Host, Kind: kindShadow, Key: key, Severity: sev,
		Title: fmt.Sprintf("Asset nello scope fuori inventario: %s", v.Host),
		Detail: fmt.Sprintf("Il %s %s e' stato trovato dalla discovery (%s) ed e' nello scope, ma l'inventario dichiarato non lo conosce: "+
			"nessuno ne risulta responsabile, e un asset senza responsabile non viene aggiornato ne' dismesso. "+
			"Verificare a chi appartiene e aggiungerlo all'inventario, oppure dismetterlo.", tipo, v.Host, strings.Join(v.sorgenti(), ", ")),
		Evidence:   ev,
		References: []string{"https://www.cisecurity.org/controls/inventory-and-control-of-enterprise-assets"},
	}
	return f, f.Normalize()
}

func testiReti(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

func nonNil(l []any) []any {
	if l == nil {
		return []any{}
	}
	return l
}
