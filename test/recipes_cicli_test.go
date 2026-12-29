package test

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"

	"github.com/stretchr/testify/require"
)

// manifestDi è ciò che il controllo dei cicli legge dal catalogo.
type manifestDi interface {
	Get(id string) (pluginhost.Entry, bool)
}

// itera dice se il nodo chiede i giri con la sua config, e su quale porta.
func itera(n nodoRicetta) (string, bool) {
	it, ok := iteratori[n.plugin]
	if !ok {
		return "", false
	}
	if it.opzione == "" {
		return it.porta, true
	}
	acceso := it.def
	if n.config != "" {
		var cfg map[string]any
		if err := json.Unmarshal([]byte(n.config), &cfg); err == nil {
			if v, ok := cfg[it.opzione].(bool); ok {
				acceso = v
			}
		}
	}
	return it.porta, acceso
}

// controllaCicli applica alla ricetta le regole dei cicli dell'engine.
func controllaCicli(r *ricetta, cat manifestDi) []string {
	perChiave := map[string]nodoRicetta{}
	for _, n := range r.nodi {
		perChiave[n.chiave] = n
	}
	adiacenti := map[string][]string{}
	for _, a := range r.archi {
		da, _, _ := strings.Cut(a[0], ".")
		verso, _, _ := strings.Cut(a[1], ".")
		adiacenti[da] = append(adiacenti[da], verso)
	}
	raccoglie := func(chiave string) bool {
		e, ok := cat.Get(perChiave[chiave].plugin)
		return ok && e.Manifest.Collects
	}
	var problemi []string
	// L'engine tiene un valore per porta di ingresso: con due edge sulla
	// stessa porta ne arriva uno solo. Per unire i rami servono porte
	// diverse (findings_b, merge).
	sorgenti := map[string]string{}
	for _, a := range r.archi {
		if prima, ok := sorgenti[a[1]]; ok {
			problemi = append(problemi, fmt.Sprintf("%s riceve sia %s sia %s: arriva un valore solo", a[1], prima, a[0]))
		}
		sorgenti[a[1]] = a[0]
	}
	for _, n := range r.nodi {
		porta, ok := itera(n)
		if !ok {
			continue
		}
		for _, a := range r.archi {
			da, p, _ := strings.Cut(a[0], ".")
			if da == n.chiave && p != porta {
				problemi = append(problemi, fmt.Sprintf("%s → %s: durante i giri %s consegna solo la porta %q, l'edge non porta niente", a[0], a[1], n.chiave, porta))
			}
		}
		// I nodi del ciclo: tutto ciò che sta a valle, fino a collect.
		dentro := map[string]bool{}
		var visita func(string)
		visita = func(k string) {
			for _, s := range adiacenti[k] {
				if dentro[s] || raccoglie(s) {
					continue
				}
				dentro[s] = true
				visita(s)
			}
		}
		visita(n.chiave)
		for k := range dentro {
			m := perChiave[k]
			e, _ := cat.Get(m.plugin)
			switch {
			case m.plugin == nodoEventi:
				problemi = append(problemi, fmt.Sprintf("%s è dentro il ciclo di %s: finding-events gira solo a fine run", k, n.chiave))
			case m.plugin == nodoApprovazione:
				problemi = append(problemi, fmt.Sprintf("%s è dentro il ciclo di %s: approval-gate mette in attesa il run intero", k, n.chiave))
			case e.Manifest.State:
				problemi = append(problemi, fmt.Sprintf("%s è dentro il ciclo di %s: lo stato del nodo è in sola lettura nei giri", k, n.chiave))
			}
		}
	}
	sort.Strings(problemi)
	return problemi
}

// TestControlloDeiCicli: il controllo riconosce gli errori di ciclo che la
// validazione dell'API non vede, quelli delle prime versioni di R1 e R5.
func TestControlloDeiCicli(t *testing.T) {
	reg := pluginhost.NewRegistry()
	for _, m := range []plugincontract.Manifest{
		{Name: "surface-scope", Outputs: []plugincontract.Port{{Name: "host"}, {Name: "urls"}, {Name: "findings"}}},
		{Name: "k8s-audit", Outputs: []plugincontract.Port{{Name: "image"}, {Name: "relations"}}},
		{Name: "collect", Collects: true},
		{Name: "port-scan"}, {Name: "web-crawl"}, {Name: "ct-monitor", State: true},
	} {
		_, err := reg.Register(manifestRunner{m})
		require.NoError(t, err)
	}
	r := nuova("prova").
		n("scope", "surface-scope", "").
		n("ports", "port-scan", "").
		n("crawl", "web-crawl", `{"iterate":false}`).
		n("col", "collect", "").
		n("events", nodoEventi, "").
		n("ct", "ct-monitor", "").
		e("scope.host", "ports.host").
		e("scope.urls", "crawl.url").
		e("ports.findings", "col.in").
		e("col.out", "events.findings").
		e("scope.findings", "ct.domain")
	got := controllaCicli(r, reg)
	require.Len(t, got, 3, "%v", got)
	require.Contains(t, got[0], "ct è dentro il ciclo di scope")
	require.Contains(t, got[1], "scope.findings → ct.domain")
	require.Contains(t, got[2], "scope.urls → crawl.url")

	// Il ciclo si chiude a collect: finding-events dopo collect va bene,
	// subito a valle dell'iteratore no.
	r2 := nuova("prova2").
		n("k8s", "k8s-audit", "").
		n("events", nodoEventi, "").
		e("k8s.image", "events.findings")
	require.Equal(t, []string{"events è dentro il ciclo di k8s: finding-events gira solo a fine run"}, controllaCicli(r2, reg))
	// Con iterate spento il nodo non itera.
	r3 := nuova("prova3").
		n("k8s", "k8s-audit", `{"iterate":false}`).
		n("events", nodoEventi, "").
		e("k8s.relations", "events.findings")
	require.Empty(t, controllaCicli(r3, reg))
	// La prima R1 univa quattro fonti con un collect: arrivava solo l'ultima.
	r4 := nuova("prova4").
		n("a", "port-scan", "").n("b", "port-scan", "").n("col", "collect", "").
		e("a.findings", "col.in").e("b.findings", "col.in")
	require.Equal(t, []string{"col.in riceve sia a.findings sia b.findings: arriva un valore solo"}, controllaCicli(r4, reg))
}
