package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// tagDMARC interpreta "v=DMARC1; p=reject; pct=100".
func tagDMARC(record string) map[string]string {
	out := map[string]string{}
	for _, parte := range strings.Split(record, ";") {
		k, v, ok := strings.Cut(parte, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if _, gia := out[k]; !gia {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

// verificaDMARC cerca _dmarc sul dominio e, se manca, risale verso i domini
// padre come fa la ricerca ad albero di DMARCbis: per un sottodominio vale la
// policy sp (o p) del dominio organizzativo.
func verificaDMARC(ctx context.Context, r risolutore, dominio string, res map[string]any, racc *raccolta, nuovo costruttore) {
	rif := "https://www.rfc-editor.org/rfc/rfc7489"
	var record, trovatoSu string
	for d := dominio; strings.Contains(d, "."); d = d[strings.Index(d, ".")+1:] {
		txt, err := r.LookupTXT(ctx, "_dmarc."+d)
		if err != nil && !nonTrovato(err) {
			racc.fallito("dmarc", err)
			return
		}
		dm := recordConPrefisso(txt, "v=DMARC1")
		if len(dm) > 1 {
			racc.problema(nuovo("dmarc", plugincontract.SeverityMedium, fmt.Sprintf("%d record DMARC su _dmarc.%s: ne e' ammesso uno solo", len(dm), d),
				"Con piu' record DMARC i destinatari ignorano la policy. Lasciarne uno solo.",
				map[string]any{"records": troncaTutti(dm)}, rif))
			return
		}
		if len(dm) == 1 {
			record, trovatoSu = dm[0], d
			break
		}
	}
	if record == "" {
		racc.problema(nuovo("dmarc", plugincontract.SeverityMedium, "Record DMARC assente",
			"Senza DMARC i destinatari non sanno cosa fare della posta che fallisce SPF e DKIM, e il titolare non riceve report. Pubblicare _dmarc con p=quarantine o p=reject.",
			nil, rif))
		return
	}

	tag := tagDMARC(record)
	policy := strings.ToLower(tag["p"])
	if trovatoSu != dominio && tag["sp"] != "" {
		policy = strings.ToLower(tag["sp"])
	}
	res["dmarc"] = tronca(record, maxValore)
	res["dmarc_policy"] = policy
	if trovatoSu != dominio {
		res["dmarc_inherited_from"] = trovatoSu
	}
	ev := map[string]any{"record": tronca(record, maxValore), "policy": policy, "found_at": "_dmarc." + trovatoSu}
	if rua := tag["rua"]; rua != "" {
		ev["rua"] = tronca(rua, 200)
	}
	switch policy {
	case "none":
		racc.problema(nuovo("dmarc", plugincontract.SeverityMedium, "DMARC con p=none: solo monitoraggio",
			"p=none chiede i report ma non protegge: la posta contraffatta viene consegnata. Passare a p=quarantine e poi a p=reject.", ev, rif))
	case "quarantine", "reject":
		pct := 100
		if v, err := strconv.Atoi(tag["pct"]); err == nil {
			pct = v
		}
		if pct < 100 {
			ev["pct"] = pct
			racc.problema(nuovo("dmarc", plugincontract.SeverityLow, fmt.Sprintf("DMARC p=%s applicato solo al %d%% dei messaggi", policy, pct),
				"Con pct sotto 100 una parte della posta contraffatta sfugge alla policy.", ev, rif))
			return
		}
		racc.ok("dmarc", "p="+policy)
	default:
		racc.problema(nuovo("dmarc", plugincontract.SeverityMedium, "DMARC senza una policy valida",
			"Il tag p manca o non e' none, quarantine o reject: i destinatari ignorano il record.", ev, rif))
	}
}
