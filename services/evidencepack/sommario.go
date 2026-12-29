package evidencepack

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go-va-continous-scanner/plugincontract"
)

// testoLeggimi spiega il pacchetto e come verificarlo.
func testoLeggimi(d *dati, keyID string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n\n", d.imp.titolo, strings.Repeat("=", min(utf8.RuneCountInString(d.imp.titolo), 80)))
	fmt.Fprintf(&b, "Framework: %s\nPeriodo: dal %s al %s (%d giorni)\nGenerato il: %s\n", d.framework.Name,
		d.da.Format("2006-01-02"), d.a.Format("2006-01-02"), d.imp.giorni, d.generato.Format(time.RFC3339))
	fmt.Fprintf(&b, "Perimetro: %s\n\n", perimetro(d.imp))
	b.WriteString(avvertenza + "\n\n")
	b.WriteString("Contenuto\n---------\n")
	for _, r := range [][2]string{
		{fileSintesi, "sintesi per chi conduce l'audit"},
		{fileControlli, "stato dei controlli del framework, con la fonte"},
		{fileAperti, "finding aperti alla generazione"},
		{fileRisolti, "finding risolti nel periodo, con scadenza SLA"},
		{fileAccettati, "rischi accettati aperti, con motivo, scadenza e chi li ha accettati"},
		{fileSLA, "aderenza alla politica SLA per gravità"},
		{fileRun, "run dei workflow nel periodo"},
		{fileCopertura, "host dell'inventario e ultimo finding visto nel periodo"},
		{fileManifest, "SHA-256 di ogni file"},
		{fileFirma, "firma ed25519 di manifest.json (64 byte grezzi)"},
	} {
		fmt.Fprintf(&b, "- %s: %s\n", r[0], r[1])
	}
	fmt.Fprintf(&b, `
Verifica
--------
1. La chiave pubblica si scarica dalla console: GET /api/evidence-pack/public-key
   (campo pem, salvato come chiave.pem). Il suo key_id deve essere %s.
2. openssl pkeyutl -verify -pubin -inkey chiave.pem -rawin -in manifest.json -sigfile manifest.sig
3. sha256sum di ogni file deve coincidere con manifest.json.

La chiave deriva dalla chiave dei segreti dell'installazione: se questa
cambia, cambia anche la chiave di firma. Conservate la chiave pubblica
insieme ai pacchetti che archiviate.
`, keyID)
	return b.String()
}

func perimetro(imp impostazioni) string {
	var parti []string
	if len(imp.workflow) > 0 {
		ids := make([]string, len(imp.workflow))
		for i, id := range imp.workflow {
			ids[i] = "#" + strconv.FormatUint(uint64(id), 10)
		}
		parti = append(parti, "workflow "+strings.Join(ids, ", "))
	}
	if imp.tag != "" {
		parti = append(parti, "host con tag "+imp.tag)
	}
	if len(parti) == 0 {
		return "tutti i workflow e gli host"
	}
	return strings.Join(parti, "; ")
}

// inDiscussione conta i controlli messi in discussione.
func inDiscussione(cs []statoControllo) int {
	n := 0
	for _, c := range cs {
		if c.InDiscussione {
			n++
		}
	}
	return n
}

// markdown è il riepilogo per notify, Slack e Teams.
func markdown(d *dati, p *pacchetto) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s**\n\n", d.imp.titolo)
	fmt.Fprintf(&b, "%s, periodo %s → %s. Perimetro: %s.\n\n", d.framework.Name, d.da.Format("2006-01-02"), d.a.Format("2006-01-02"), perimetro(d.imp))
	fmt.Fprintf(&b, "- Controlli in discussione: %d su %d\n", inDiscussione(d.controlli), len(d.controlli))
	fmt.Fprintf(&b, "- Finding aperti: %d (critical %d, high %d); nuovi nel periodo %d, risolti %d\n",
		d.totAperti, d.perGravita[string(plugincontract.SeverityCritical)], d.perGravita[string(plugincontract.SeverityHigh)], d.nuoviPeriodo, d.risoltiPeriodo)
	if pct, ok := aderenza(d.sla); ok {
		fmt.Fprintf(&b, "- Aderenza SLA dei risolti: %.1f%%\n", pct)
	} else {
		b.WriteString("- Aderenza SLA: nessun risolto con scadenza nel periodo\n")
	}
	ritardo := 0
	for _, g := range d.sla {
		ritardo += g.InRitardo
	}
	fmt.Fprintf(&b, "- Aperti in ritardo sullo SLA: %d; rischi accettati: %d\n", ritardo, d.totAccettati)
	run, ok := 0, 0
	for _, r := range d.run {
		run += r.Totali
		ok += r.Riusciti
	}
	fmt.Fprintf(&b, "- Run nel periodo: %d (riusciti %d) su %d workflow\n", run, ok, len(d.run))
	coperti, totale, fuori := d.copertura()
	if totale > 0 {
		fmt.Fprintf(&b, "- Copertura dell'inventario: %d host su %d con finding nel periodo; %d host fuori inventario\n", coperti, totale, fuori)
	} else {
		fmt.Fprintf(&b, "- Copertura: inventario vuoto; %d host con finding nel periodo\n", fuori)
	}
	var ctrl []string
	for _, c := range d.controlli {
		if c.InDiscussione && len(ctrl) < 10 {
			ctrl = append(ctrl, fmt.Sprintf("  - %s %s: %s", c.ID, c.Titolo, c.Stato))
		}
	}
	if len(ctrl) > 0 {
		b.WriteString("\nControlli in discussione:\n" + strings.Join(ctrl, "\n") + "\n")
	}
	fmt.Fprintf(&b, "\nManifest SHA-256 `%s`, firma ed25519, chiave %s.\n", p.manifestSHA, p.keyID)
	for _, a := range d.avvisi {
		b.WriteString("\n> " + a + "\n")
	}
	b.WriteString("\n_" + avvertenza + "_\n")
	return b.String()
}

// sommario è l'uscita result.
func sommario(d *dati, p *pacchetto, allegato bool) map[string]any {
	coperti, totale, fuori := d.copertura()
	run := 0
	for _, r := range d.run {
		run += r.Totali
	}
	out := map[string]any{
		"framework":               d.imp.framework,
		"framework_name":          d.framework.Name,
		"period_from":             d.da.Format(time.RFC3339),
		"period_to":               d.a.Format(time.RFC3339),
		"controls":                len(d.controlli),
		"controls_in_question":    inDiscussione(d.controlli),
		"open_findings":           d.totAperti,
		"resolved_in_period":      d.totRisolti,
		"accepted_risks":          d.totAccettati,
		"new_events":              d.nuoviPeriodo,
		"resolved_events":         d.risoltiPeriodo,
		"runs":                    run,
		"inventory_hosts":         totale,
		"inventory_hosts_seen":    coperti,
		"hosts_outside_inventory": fuori,
		"manifest_sha256":         p.manifestSHA,
		"key_id":                  p.keyID,
		"filename":                p.nome,
		"zip_bytes":               len(p.zip),
		"attachment":              allegato,
		"partial":                 d.parziale,
	}
	if pct, ok := aderenza(d.sla); ok {
		out["sla_adherence_percent"] = pct
	}
	if len(d.avvisi) > 0 {
		out["warning"] = strings.Join(d.avvisi, "; ")
	}
	return out
}
