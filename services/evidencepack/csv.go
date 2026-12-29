package evidencepack

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"sort"
	"strconv"
	"time"
	"unicode/utf8"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/services/findings"
)

// scriviCSV compone un CSV con la formula injection neutralizzata: titoli,
// asset ed evidenze arrivano da ciò che è stato scansionato.
func scriviCSV(intestazione []string, righe [][]string) []byte {
	var buf bytes.Buffer
	// BOM: Excel apre il CSV in UTF-8 e le lettere accentate restano tali.
	buf.Write([]byte{0xef, 0xbb, 0xbf})
	w := csv.NewWriter(&buf)
	_ = w.Write(intestazione)
	for _, r := range righe {
		for i := range r {
			r[i] = findings.CSVCell(r[i])
		}
		_ = w.Write(r)
	}
	w.Flush()
	return buf.Bytes()
}

func csvControlli(d *dati) []byte {
	righe := make([][]string, 0, len(d.controlli))
	for _, c := range d.controlli {
		righe = append(righe, []string{d.framework.Name, c.ID, c.Titolo, c.Stato, strconv.Itoa(c.Finding), strconv.Itoa(c.Asset), c.Gravita, c.Fonte})
	}
	return scriviCSV([]string{"framework", "controllo", "titolo", "stato", "finding", "asset", "gravita_massima", "fonte"}, righe)
}

func data(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// evidenza serializza l'evidenza di un finding entro evidence_bytes, senza
// spezzare un carattere.
func evidenza(ev map[string]any, n int) string {
	if n == 0 || len(ev) == 0 {
		return ""
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return ""
	}
	if len(b) <= n {
		return string(b)
	}
	const segno = "…[troncata]"
	taglio := max(n-len(segno), 0)
	for taglio > 0 && !utf8.RuneStart(b[taglio]) {
		taglio--
	}
	return string(b[:taglio]) + segno
}

func csvFinding(d *dati, fs []dto.FindingDTO, triage bool) []byte {
	intestazione := []string{"id", "fingerprint", "workflow_id", "host", "asset", "kind", "key", "severity", "title",
		"status", "first_seen", "last_seen", "resolved_at", "due_at", "overdue", "triage_state", "owner", "criticality", "evidence"}
	if triage {
		intestazione = append(intestazione, "triage_reason", "triage_expires_at", "triage_updated_by", "triage_updated_at")
	}
	righe := make([][]string, 0, len(fs))
	for _, f := range fs {
		first, last := f.FirstSeen, f.LastSeen
		r := []string{strconv.FormatUint(uint64(f.ID), 10), f.Fingerprint, strconv.FormatUint(uint64(f.WorkflowID), 10),
			f.Host, f.Asset, f.Kind, f.Key, f.Severity, f.Title, string(f.Status), data(&first), data(&last),
			data(f.ResolvedAt), data(f.DueAt), strconv.FormatBool(f.Overdue), string(f.TriageState), f.Owner, f.Criticality,
			evidenza(f.Evidence, d.imp.evidenza)}
		if triage {
			r = append(r, f.TriageReason, data(f.TriageExpiresAt), f.TriageUpdatedBy, data(f.TriageUpdatedAt))
		}
		righe = append(righe, r)
	}
	return scriviCSV(intestazione, righe)
}

func csvSLA(d *dati) []byte {
	var righe [][]string
	for _, s := range findings.Severities {
		g := d.sla[string(s)]
		pct := ""
		if conScadenza := g.Risolti - g.SenzaScadenza; conScadenza > 0 {
			pct = strconv.FormatFloat(100*float64(g.RisoltiInTempo)/float64(conScadenza), 'f', 1, 64)
		}
		giorni := strconv.Itoa(g.Giorni)
		if g.Giorni == 0 {
			giorni = "nessuna scadenza"
		}
		righe = append(righe, []string{string(s), giorni, strconv.Itoa(g.Aperti), strconv.Itoa(g.InRitardo),
			strconv.Itoa(g.Risolti), strconv.Itoa(g.RisoltiInTempo), pct})
	}
	return scriviCSV([]string{"severity", "giorni_sla", "aperti", "aperti_in_ritardo", "risolti_nel_periodo", "risolti_entro_sla", "aderenza_percentuale"}, righe)
}

func csvRun(d *dati) []byte {
	righe := make([][]string, 0, len(d.run))
	for _, r := range d.run {
		righe = append(righe, []string{strconv.FormatUint(uint64(r.WorkflowID), 10), r.Workflow, strconv.Itoa(r.Totali),
			strconv.Itoa(r.Riusciti), strconv.Itoa(r.Falliti), data(&r.Ultimo)})
	}
	return scriviCSV([]string{"workflow_id", "workflow", "run", "riusciti", "falliti", "ultimo_run"}, righe)
}

func csvCopertura(d *dati) []byte {
	inv := map[string]bool{}
	var righe [][]string
	for _, h := range d.inventario {
		inv[h] = true
		visto, ok := d.visti[h]
		stato := "nessun finding nel periodo"
		if ok {
			stato = "visto nel periodo"
		}
		righe = append(righe, []string{h, "sì", stato, data(&visto)})
	}
	fuori := make([]string, 0)
	for h := range d.visti {
		if !inv[h] {
			fuori = append(fuori, h)
		}
	}
	sort.Strings(fuori)
	for _, h := range fuori {
		v := d.visti[h]
		righe = append(righe, []string{h, "no", "visto nel periodo, fuori inventario", data(&v)})
	}
	return scriviCSV([]string{"host", "in_inventario", "stato", "ultimo_finding_visto"}, righe)
}
