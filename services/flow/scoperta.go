package flow

// Scoperta degli asset.
//
// A fine run gli host che il run ha visto entrano nell'inventario degli
// asset (services/assets.Osservati): quelli dei finding dei nodi riusciti e
// quelli delle porte di uscita che il manifest segna come Discovery
// (sottodomini, host nello scope, CI di un CMDB). Un host nuovo è
// "discovered": una persona lo conferma, e solo allora i trigger sugli
// asset lo scansionano; oppure lo esclude, e resta escluso. Un nodo riusato
// da una ripresa non ha guardato di nuovo: i suoi host non contano.

import (
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/assets"
	"go-va-continous-scanner/services/findings"
)

// campiScoperta sono i campi di un oggetto su una porta di scoperta da cui
// si prende l'host, nell'ordine: il primo che dà un host vince.
var campiScoperta = []string{"host", "hostname", "fqdn", "ip", "address", "name", "value"}

// registraScoperti aggiunge agli asset gli host visti dal run e ritorna
// quanti sono nuovi. Un errore resta nel log: il run è già salvato.
func (s *Service) registraScoperti(wf *model.Workflow, runID uint, risultati []NodeResult) int {
	plugin := make(map[uint]string, len(wf.Nodes))
	for _, n := range wf.Nodes {
		plugin[n.ID] = n.PluginID
	}
	fonte := map[string]string{}
	aggiungi := func(h string, nodo uint) {
		if h == "" || len(fonte) >= assets.MaxScopertiPerRun {
			return
		}
		if _, ok := fonte[h]; !ok {
			fonte[h] = fmt.Sprintf("workflow %d · %s", wf.ID, nomePlugin(plugin[nodo]))
		}
	}
	for _, nr := range risultati {
		if nr.Status != model.RunSuccess || nr.Riusato {
			continue
		}
		c := findings.Collect([]plugincontract.Output{nr.Output})
		for _, f := range c.Findings {
			aggiungi(plugincontract.HostOf(f.Asset), nr.NodeID)
		}
		e, ok := s.registry.Get(plugin[nr.NodeID])
		if !ok {
			continue
		}
		for _, p := range e.Manifest.Outputs {
			if !p.Discovery {
				continue
			}
			for _, h := range HostScoperti(nr.Output.Data[p.Name], assets.MaxScopertiPerRun) {
				aggiungi(h, nr.NodeID)
			}
		}
	}
	if len(fonte) == 0 {
		return 0
	}
	nuovi, err := assets.NewStore(s.db).OsservatiIn(fonte, time.Now().UTC(), wf.Team)
	if err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("run %d: aggiornamento degli asset scoperti fallito", runID))
		return 0
	}
	if nuovi > 0 {
		logger.LogInfo(fmt.Sprintf("run %d (workflow %d): %d asset nuovi da confermare", runID, wf.ID, nuovi))
	}
	return nuovi
}

// HostScoperti estrae gli host da un valore di una porta di scoperta: una
// stringa, una lista di stringhe o di oggetti (vedi campiScoperta), al
// massimo max, senza doppioni. Solo un livello di lista: una porta di
// scoperta è un elenco di host, non un documento da esplorare.
func HostScoperti(v any, max int) []string {
	visto := map[string]bool{}
	var out []string
	uno := func(e any) {
		if len(out) >= max {
			return
		}
		var h string
		switch t := e.(type) {
		case string:
			h = plugincontract.HostOf(t)
		case map[string]any:
			for _, c := range campiScoperta {
				if s, ok := t[c].(string); ok {
					if h = plugincontract.HostOf(s); h != "" {
						break
					}
				}
			}
		}
		if h != "" && !visto[h] {
			visto[h] = true
			out = append(out, h)
		}
	}
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			uno(e)
		}
	case []string:
		for _, e := range t {
			uno(e)
		}
	default:
		uno(v)
	}
	return out
}

// nomePlugin toglie il runtime dall'ID del plugin.
func nomePlugin(id string) string {
	nome, _, _ := strings.Cut(id, "@")
	return nome
}
