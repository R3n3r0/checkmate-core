package exposuregraph

import (
	"context"
	"net/netip"
	"sort"
	"strings"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/runctx"
)

// decoraNodi applica zone, metadati degli host, entry point e bersagli.
func decoraNodi(ctx context.Context, g *grafo, imp impostazioni, src Sorgente) error {
	host := []string{}
	ids := make([]string, 0, len(g.nodi))
	for id, n := range g.nodi {
		ids = append(ids, id)
		if n.host != "" {
			host = append(host, n.host)
		}
	}
	sort.Strings(ids)
	sort.Strings(host)
	meta, err := src.MetaFor(host)
	if err != nil {
		return erroreLettura(ctx)
	}
	// Un workflow di un team non riceve i metadati degli asset di altri team.
	perimetro := runctx.PerimetroDi(ctx)
	for h, m := range meta {
		if !perimetro.Vede(m.Team) {
			delete(meta, h)
		}
	}
	for _, id := range ids {
		n := g.nodi[id]
		if n.id == g.radice {
			continue
		}
		chiave := strings.ToLower(n.label)
		if n.host != "" {
			chiave = n.host
			decoraHost(g, imp, n, meta[n.host])
		}
		if imp.hostEntry[chiave] && !n.entry {
			n.entry, n.motivoEntry = true, "entry_hosts"
		}
		if imp.hostBersaglio[chiave] && !n.bersaglio {
			n.bersaglio, n.motivoBers = true, "target_hosts"
		}
		if imp.tipiBersaglio[n.kind] && !n.bersaglio {
			n.bersaglio, n.motivoBers = true, "tipo "+n.kind
		}
		if n.entry {
			g.collega(g.radice, n.id, findingkit.RelEspone, false)
		}
	}
	return nil
}

// decoraHost applica a un nodo host i suoi metadati: criticità, owner, tag,
// bersaglio per criticità, IP pubblico e appartenenza alle zone.
func decoraHost(g *grafo, imp impostazioni, n *nodo, m model.AssetMeta) {
	n.criticita, n.owner, n.tags = m.Criticality, m.Owner, findings.SplitTags(m.Tags)
	for _, t := range n.tags {
		if imp.tagEntry[t] && !n.entry {
			n.entry, n.motivoEntry = true, "tag "+t
		}
		if imp.tagBersaglio[t] && !n.bersaglio {
			n.bersaglio, n.motivoBers = true, "tag "+t
		}
	}
	if imp.critBersaglio > 0 && m.CriticalityRank >= imp.critBersaglio && !n.bersaglio {
		n.bersaglio, n.motivoBers = true, "criticità "+m.Criticality
	}
	if imp.ipPubblici && !n.entry && ipPubblico(n.host) {
		n.entry, n.motivoEntry = true, "IP pubblico"
	}
	if ip, err := netip.ParseAddr(n.host); err == nil {
		for _, z := range imp.zone {
			if dentro(z, ip) {
				zn := g.nodo(findingkit.ImprontaEntita(tipoZona, z.nome), z.nome, tipoZona)
				g.collega(n.id, zn.id, findingkit.RelMembro, true)
				g.collega(zn.id, n.id, findingkit.RelMembro, false)
			}
		}
	}
}

// ordinaGrafo rende deterministici archi uscenti e debolezze di ogni nodo.
func ordinaGrafo(g *grafo) {
	for id := range g.uscenti {
		sort.Slice(g.uscenti[id], func(i, j int) bool {
			a, b := g.uscenti[id][i], g.uscenti[id][j]
			if a.a != b.a {
				return a.a < b.a
			}
			if a.tipo != b.tipo {
				return a.tipo < b.tipo
			}
			return !a.pivot && b.pivot
		})
	}
	for _, n := range g.nodi {
		sort.Slice(n.deboli, func(i, j int) bool {
			if n.deboli[i].sev.Rank() != n.deboli[j].sev.Rank() {
				return n.deboli[i].sev.Rank() > n.deboli[j].sev.Rank()
			}
			return n.deboli[i].fp < n.deboli[j].fp
		})
	}
}
