package main

import (
	"fmt"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

func (is Issue) finding() plugincontract.Finding {
	r := is.Regola
	fps := make([]string, 0, len(is.Membri))
	kinds := map[string]bool{}
	hosts := map[string]bool{}
	for _, m := range is.Membri {
		fps = append(fps, m.Fingerprint())
		kinds[m.Kind] = true
		hosts[findingkit.Host(m.Asset)] = true
	}
	sort.Strings(fps)
	ev := map[string]any{
		"rule": r.Name, "scope": r.Scope, "member_count": len(is.Membri),
		"kinds": ordinate(kinds), "base_severity": string(is.Base),
		"raised": is.Gravita.Rank() > is.Base.Rank(),
	}
	if len(fps) > maxMembriEvidenza {
		ev["members"] = fps[:maxMembriEvidenza]
		ev["members_truncated"] = true
	} else {
		ev["members"] = fps
	}
	if as := ordinate(hosts); len(as) > maxAssetEvidenza {
		ev["assets"] = as[:maxAssetEvidenza]
		ev["asset_count"] = len(as)
	} else {
		ev["assets"] = as
		ev["asset_count"] = len(as)
	}
	var elenco []string
	for i, m := range is.Membri {
		if i >= maxMembriDettaglio {
			elenco = append(elenco, fmt.Sprintf("altri %d", len(is.Membri)-i))
			break
		}
		elenco = append(elenco, fmt.Sprintf("%s %s su %s (%s)", m.Kind, m.Key, m.Asset, m.Severity))
	}
	etichetta := is.Asset
	if is.Porta > 0 {
		etichetta = fmt.Sprintf("%s porta %d", is.Asset, is.Porta)
	}
	f := plugincontract.Finding{
		Asset: is.Asset, Kind: findingkit.KindCorrelation, Key: r.Name + "/" + is.Gruppo,
		Severity: is.Gravita,
		Title:    findingkit.Tronca(r.Title+": "+etichetta, 400),
		Detail:   findingkit.Tronca(strings.TrimSpace(r.Detail+" Membri: "+strings.Join(elenco, "; ")+"."), 8000),
		Evidence: ev, References: r.References,
	}
	if is.Porta > 0 {
		f.Port = is.Porta
		for _, m := range is.Membri {
			if m.Protocol != "" {
				f.Protocol = m.Protocol
				break
			}
		}
	}
	return f
}
