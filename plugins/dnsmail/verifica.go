package main

import (
	"context"
	"errors"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// Verifica esegue i controlli. Ritorna sempre un esito.
func Verifica(ctx context.Context, r risolutore, dominio string) (map[string]any, *raccolta) {
	racc := &raccolta{righe: []map[string]any{}, findings: []plugincontract.Finding{}}
	res := map[string]any{"domain": dominio}
	nuovo := func(chiave string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any, rif ...string) plugincontract.Finding {
		return plugincontract.Finding{
			Asset: dominio, Kind: kindDNSMail, Key: chiave, Severity: sev,
			Title: titolo, Detail: dettaglio, Evidence: ev, References: rif,
		}
	}

	riceve := verificaMX(ctx, r, dominio, res, racc, nuovo)
	verificaSPF(ctx, r, dominio, res, racc, nuovo)
	verificaDMARC(ctx, r, dominio, res, racc, nuovo)
	verificaCAA(ctx, r, dominio, res, racc, nuovo)
	if riceve {
		verificaMTASTS(ctx, r, dominio, res, racc, nuovo)
	}

	res["complete"] = !racc.incompleto
	if len(racc.errori) > 0 {
		res["errors"] = racc.errori
	}
	res["findings"] = len(racc.findings)
	return res, racc
}

type costruttore func(chiave string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any, rif ...string) plugincontract.Finding

// verificaMX ritorna true se il dominio riceve posta (ha MX non nulli).
func verificaMX(ctx context.Context, r risolutore, dominio string, res map[string]any, racc *raccolta, nuovo costruttore) bool {
	mx, err := r.LookupMX(ctx, dominio)
	if err != nil && !nonTrovato(err) {
		racc.fallito("mx", err)
		return false
	}
	elenco := make([]map[string]any, 0, len(mx))
	nullo := false
	for _, m := range mx {
		host := strings.TrimSuffix(m.Host, ".")
		if host == "" {
			nullo = true // MX nullo, RFC 7505: "." con preferenza 0
		}
		elenco = append(elenco, map[string]any{"host": m.Host, "pref": m.Pref})
	}
	res["mx"] = elenco
	switch {
	case len(mx) == 0:
		racc.problema(nuovo("mx", plugincontract.SeverityInfo, "Nessun record MX",
			"Il dominio non dichiara server di posta: i mittenti ripiegano sul record A. Se il dominio non deve ricevere posta, pubblicare un MX nullo (RFC 7505) e un SPF v=spf1 -all.",
			nil, "https://www.rfc-editor.org/rfc/rfc7505"))
		return false
	case nullo && len(mx) == 1:
		racc.ok("mx", "MX nullo: il dominio dichiara di non ricevere posta")
		return false
	}
	nomi := make([]string, 0, len(mx))
	for _, m := range mx {
		nomi = append(nomi, strings.TrimSuffix(m.Host, "."))
	}
	racc.ok("mx", strings.Join(nomi, ", "))
	return true
}

// recordConPrefisso filtra i TXT che iniziano con il prefisso (v=spf1,
// v=DMARC1...), senza distinguere maiuscole, seguito da spazio, ; o fine.
func recordConPrefisso(txt []string, prefisso string) []string {
	var out []string
	for _, t := range txt {
		t = strings.TrimSpace(t)
		if len(t) < len(prefisso) || !strings.EqualFold(t[:len(prefisso)], prefisso) {
			continue
		}
		if resto := t[len(prefisso):]; resto == "" || resto[0] == ' ' || resto[0] == ';' {
			out = append(out, t)
		}
	}
	return out
}

// verificaCAA cerca i record CAA risalendo l'albero, come fanno le CA (RFC
// 8659, 3): vale il primo insieme non vuoto, sul dominio o su un padre.
func verificaCAA(ctx context.Context, r risolutore, dominio string, res map[string]any, racc *raccolta, nuovo costruttore) {
	for d := dominio; strings.Contains(d, "."); d = d[strings.Index(d, ".")+1:] {
		rec, err := r.LookupCAA(ctx, d)
		if errors.Is(err, errCAANonDisponibile) {
			racc.righe = append(racc.righe, map[string]any{"check": "caa", "ok": true, "severity": "", "detail": "non verificato — " + err.Error()})
			res["caa_error"] = err.Error()
			return
		}
		if err != nil && !nonTrovato(err) {
			racc.fallito("caa", err)
			return
		}
		if len(rec) > 0 {
			res["caa"] = rec
			if d != dominio {
				res["caa_inherited_from"] = d
			}
			var ca []string
			for _, c := range rec {
				if c.Tag == "issue" || c.Tag == "issuewild" {
					ca = append(ca, c.Valore)
				}
			}
			racc.ok("caa", "CA ammesse: "+tronca(strings.Join(ca, ", "), 200))
			return
		}
	}
	racc.problema(nuovo("caa", plugincontract.SeverityInfo, "Nessun record CAA",
		"Senza CAA qualunque CA puo' emettere certificati per il dominio. Un record CAA limita l'emissione alle CA scelte.",
		nil, "https://www.rfc-editor.org/rfc/rfc8659"))
}

func verificaMTASTS(ctx context.Context, r risolutore, dominio string, res map[string]any, racc *raccolta, nuovo costruttore) {
	txt, err := r.LookupTXT(ctx, "_mta-sts."+dominio)
	if err != nil && !nonTrovato(err) {
		racc.fallito("mta-sts", err)
		return
	}
	sts := recordConPrefisso(txt, "v=STSv1")
	if len(sts) == 1 {
		res["mta_sts"] = tronca(sts[0], maxValore)
		racc.ok("mta-sts", tronca(sts[0], 200))
		return
	}
	titolo := "MTA-STS non configurato"
	if len(sts) > 1 {
		titolo = "Piu' record MTA-STS: ne e' ammesso uno solo"
	}
	racc.problema(nuovo("mta-sts", plugincontract.SeverityInfo, titolo,
		"MTA-STS obbliga i server mittenti a consegnare la posta solo via TLS verificato, contro il downgrade di STARTTLS. Richiede il record _mta-sts e la policy su https://mta-sts.<dominio>.",
		nil, "https://www.rfc-editor.org/rfc/rfc8461"))
}
