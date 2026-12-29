package evidencepack

import (
	"go-va-continous-scanner/model"
	"strings"
	"testing"
)

func TestContenutoDeiCSV(t *testing.T) {
	src := &sorgenteFinta{finding: fixtureFinding()}
	e := nuovoExecutor(src)
	file := apri(t, esegui(t, e, `{"framework":"nis2","workflow_ids":[1,1,2],"tag":"PCI"}`, nil))

	f := src.filtri[0]
	if f.Status != model.FindingOpen || f.RisoltiDal == nil || !f.RisoltiDal.Equal(ora.AddDate(0, 0, -90)) || len(f.WorkflowIDs) != 2 || f.Tag != "pci" {
		t.Fatalf("filtro: %+v", f)
	}

	// Controlli: dallo storico dei finding compliance (nessun ingresso).
	ctrl := map[string][]string{}
	for _, r := range leggiCSV(t, file[fileControlli])[1:] {
		ctrl[r[1]] = r
	}
	if c := ctrl["21(2)(e)"]; c[3] != "in discussione" || c[4] != "3" || c[5] != "2" || c[6] != "critical" || !strings.HasPrefix(c[7], "storico") {
		t.Fatalf("21(2)(e): %v", c)
	}
	if c := ctrl["21(2)(h)"]; c[3] != "nessun finding aperto mappato" {
		t.Fatalf("21(2)(h): %v", c)
	}
	if c := ctrl["21(2)(f)"]; !strings.HasPrefix(c[3], "evidenza: 12 run riusciti su 13") {
		t.Fatalf("21(2)(f) dai run: %v", c)
	}

	// Aperti: la formula è neutralizzata, l'evidenza troncata a 2 KiB.
	aperti := leggiCSV(t, file[fileAperti])
	if len(aperti) != 5 { // intestazione + 4 aperti (compliance compresi)
		t.Fatalf("aperti: %d righe", len(aperti))
	}
	var critico []string
	for _, r := range aperti {
		if r[0] == "1" {
			critico = r
		}
	}
	if !strings.HasPrefix(critico[8], "'=") {
		t.Fatalf("formula non neutralizzata: %q", critico[8])
	}
	if ev := critico[18]; len(ev) > MaxEvidenceBytes || !strings.HasSuffix(ev, "[troncata]") {
		t.Fatalf("evidenza di %d byte", len(ev))
	}

	risolti := leggiCSV(t, file[fileRisolti])
	accettati := leggiCSV(t, file[fileAccettati])
	if len(risolti) != 3 || len(accettati) != 2 || accettati[1][19] != "rete isolata" || accettati[1][21] != "ciso" {
		t.Fatalf("risolti %d, accettati %v", len(risolti), accettati)
	}

	// SLA: un risolto su due entro la scadenza; un aperto in ritardo.
	sla := map[string][]string{}
	for _, r := range leggiCSV(t, file[fileSLA])[1:] {
		sla[r[0]] = r
	}
	if sla["critical"][3] != "1" || sla["medium"][5] != "1" || sla["medium"][6] != "100.0" || sla["high"][4] != "1" || sla["high"][6] != "0.0" {
		t.Fatalf("sla: %v", sla)
	}

	// Copertura: due host dell'inventario visti, uno no, uno fuori.
	cop := leggiCSV(t, file[fileCopertura])
	stati := map[string]string{}
	for _, r := range cop[1:] {
		stati[r[0]] = r[2]
	}
	if stati["10.0.0.5"] != "visto nel periodo" || stati["10.0.0.7"] != "nessun finding nel periodo" || stati["fuori.example"] != "visto nel periodo, fuori inventario" {
		t.Fatalf("copertura: %v", stati)
	}
	run := leggiCSV(t, file[fileRun])
	if len(run) != 2 || run[1][1] != "Perimetro" || run[1][2] != "13" {
		t.Fatalf("run: %v", run)
	}
}

func TestDORAConIngressoCompliance(t *testing.T) {
	e := nuovoExecutor(&sorgenteFinta{finding: fixtureFinding()})
	report := map[string]any{"frameworks": []any{
		map[string]any{"framework": "nis2", "controls": []any{}},
		map[string]any{"framework": "dora", "controls": []any{
			map[string]any{"id": "9(3)(a)", "title": "Trasferimento", "findings": 2.0, "assets": 1.0, "max_severity": "HIGH", "kinds": []any{"tls-protocol"}},
			map[string]any{"id": "99(z)", "title": "nuovo\ncontrollo", "findings": 1.0},
		}},
	}}
	out := esegui(t, e, `{"framework":"dora"}`, map[string]any{PortCompliance: report})
	ctrl := map[string][]string{}
	for _, r := range leggiCSV(t, apri(t, out)[fileControlli])[1:] {
		ctrl[r[1]] = r
	}
	// Dall'ingresso, non dallo storico: 9(4)(f) è aperto nello storico ma
	// il run corrente non lo mette in discussione.
	if c := ctrl["9(3)(a)"]; c[3] != "in discussione" || c[6] != "high" || !strings.HasPrefix(c[7], "compliance-map") {
		t.Fatalf("9(3)(a): %v", c)
	}
	if c := ctrl["9(4)(f)"]; c[3] != "nessun finding aperto mappato" {
		t.Fatalf("9(4)(f): %v", c)
	}
	if c := ctrl["25(1)"]; !strings.HasPrefix(c[3], "evidenza:") {
		t.Fatalf("25(1): %v", c)
	}
	if c := ctrl["24(5)"]; !strings.Contains(c[3], "aderenza SLA 50.0%") || c[7] != "aderenza SLA" {
		t.Fatalf("24(5): %v", c)
	}
	if c := ctrl["99(z)"]; c[2] != "nuovo controllo" || c[3] != "in discussione" {
		t.Fatalf("controllo fuori catalogo: %v", c)
	}
}

func TestSenzaMappaturaENessunRun(t *testing.T) {
	e := nuovoExecutor(&sorgenteFinta{finding: fixtureFinding()[:4]})
	e.Archivio = &archivioFinto{}
	out := esegui(t, e, `{"framework":"pci"}`, map[string]any{PortCompliance: "rotto"})
	res := out.Data[PortResult].(map[string]any)
	w, _ := res["warning"].(string)
	if !strings.Contains(w, "ingresso compliance ignorato") || !strings.Contains(w, "nessuna mappatura") {
		t.Fatalf("avvisi: %q", w)
	}
	ctrl := map[string][]string{}
	for _, r := range leggiCSV(t, apri(t, out)[fileControlli])[1:] {
		ctrl[r[1]] = r
	}
	if ctrl["6.3.1"][3] != "non valutato" || ctrl["11.3.1"][3] != "nessun run riuscito nel periodo" {
		t.Fatalf("controlli: %v %v", ctrl["6.3.1"], ctrl["11.3.1"])
	}
}

func TestTettoDelPacchetto(t *testing.T) {
	e := nuovoExecutor(&sorgenteFinta{finding: fixtureFinding()})
	out := esegui(t, e, `{"framework":"iso27001","max_attachment_bytes":1024}`, nil)
	if _, ok := out.Data[PortAttachment]; ok {
		t.Fatal("attachment oltre il tetto emessa")
	}
	res := out.Data[PortResult].(map[string]any)
	if res["attachment"] != false || !strings.Contains(res["warning"].(string), "oltre max_attachment_bytes") {
		t.Fatalf("result: %v", res)
	}
	if out.Data[PortReport] == nil {
		t.Fatal("riepilogo assente")
	}
}
