package evidencepack

import (
	"encoding/json"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/findings"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// Il catalogo dei controlli contiene ogni controllo che compliance-map usa
// per i quattro framework del pacchetto: lo stato di un controllo mappato
// non deve finire fra quelli "fuori catalogo".
func TestCatalogoAllineatoACompliancemap(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "plugins", "compliancemap", "mapping.json"))
	if os.IsNotExist(err) {
		t.Skip("compliance-map non presente in questa edizione: salto il controllo di allineamento")
	}
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Frameworks map[string]struct {
			Controls map[string]string `json:"controls"`
		} `json:"frameworks"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	cat, err := catalogo()
	if err != nil {
		t.Fatal(err)
	}
	for _, fw := range []string{FrameworkISO, FrameworkNIS2, FrameworkDORA, FrameworkPCI} {
		noti := map[string]bool{}
		for _, c := range cat.Frameworks[fw].Controls {
			if noti[c.ID] || c.Titolo == "" {
				t.Errorf("%s/%s duplicato o senza titolo", fw, c.ID)
			}
			noti[c.ID] = true
		}
		if len(m.Frameworks[fw].Controls) == 0 {
			t.Errorf("compliance-map non ha il framework %s", fw)
		}
		for id := range m.Frameworks[fw].Controls {
			if !noti[id] {
				t.Errorf("%s/%s di compliance-map manca in controlli.json", fw, id)
			}
		}
	}
}

// Con lo store e il database veri (SQLite): finding registrati da un run,
// run del periodo, inventario con tag.
func TestConStoreEArchivioVeri(t *testing.T) {
	logger.InitLogger()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "e.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Finding{}, &model.FindingEvent{}, &model.WorkflowRun{}, &model.Workflow{},
		&model.AssetMeta{}, &model.FindingTriageEvent{}, &model.FindingComment{}); err != nil {
		t.Fatal(err)
	}
	wf := model.Workflow{Name: "Perimetro esterno"}
	db.Create(&wf)
	run := model.WorkflowRun{WorkflowID: wf.ID, Status: model.RunSuccess}
	db.Create(&run)
	db.Create(&model.WorkflowRun{WorkflowID: wf.ID, Status: model.RunFailed})
	vecchio := model.WorkflowRun{WorkflowID: wf.ID, Status: model.RunSuccess}
	db.Create(&vecchio)
	db.Model(&vecchio).Update("created_at", time.Now().UTC().AddDate(0, 0, -200))
	db.Create(&model.AssetMeta{Host: "10.0.0.5", Tags: ",pci,"})
	db.Create(&model.AssetMeta{Host: "10.0.0.9", Tags: ",dmz,"})

	store := findings.NewStore(db)
	fs := []plugincontract.Finding{
		{Asset: "10.0.0.5:443", Kind: "tls-protocol", Key: "tls1.0", Severity: plugincontract.SeverityHigh, Title: "TLS 1.0"},
		{Asset: "workflow", Kind: "compliance", Key: "pci/4.2.1", Severity: plugincontract.SeverityHigh, Title: "PCI 4.2.1",
			Evidence: map[string]any{"findings": 1, "asset_count": 1}},
	}
	if _, err := store.RecordRun(run.ID, wf.ID, model.RunSuccess, []plugincontract.Output{{Data: map[string]any{"findings": plugincontract.FindingsData(fs)}}}); err != nil {
		t.Fatal(err)
	}

	e := New(&registroFinto{})
	e.Findings, e.Archivio, e.Firma = store, NuovoArchivio(db), firmatarioDiProva()
	out := esegui(t, e, `{"framework":"pci","period_days":30}`, nil)
	file := apri(t, out)
	ctrl := map[string][]string{}
	for _, r := range leggiCSV(t, file[fileControlli])[1:] {
		ctrl[r[1]] = r
	}
	if ctrl["4.2.1"][3] != "in discussione" || !strings.HasPrefix(ctrl["11.3.1"][3], "evidenza: 1 run riusciti su 2") {
		t.Fatalf("controlli: %v %v", ctrl["4.2.1"], ctrl["11.3.1"])
	}
	runCSV := leggiCSV(t, file[fileRun])
	if len(runCSV) != 2 || runCSV[1][1] != "Perimetro esterno" || runCSV[1][2] != "2" || runCSV[1][4] != "1" {
		t.Fatalf("run: %v", runCSV)
	}
	res := out.Data[PortResult].(map[string]any)
	if res["inventory_hosts"] != 2 || res["inventory_hosts_seen"] != 1 || res["open_findings"] != 2 {
		t.Fatalf("result: %v", res)
	}

	// Con il tag pci: l'inventario è solo 10.0.0.5, e il finding compliance
	// del workflow (senza host) esce dal perimetro.
	out = esegui(t, e, `{"framework":"pci","tag":"pci"}`, nil)
	res = out.Data[PortResult].(map[string]any)
	if res["inventory_hosts"] != 1 || res["open_findings"] != 1 {
		t.Fatalf("result con tag: %v", res)
	}
}

// TestDerivatiFuoriDallSLA: i kind derivati di tutti i nodi di analisi
// (attack-path, ssvc, root-cause, ioc-match…) riassumono finding già contati
// e non entrano nell'aderenza SLA, né aperti né risolti.
func TestDerivatiFuoriDallSLA(t *testing.T) {
	fs := fixtureFinding()
	for i, k := range findingkit.KindDerivati() {
		fs = append(fs,
			dto.FindingDTO{ID: uint(100 + 2*i), Host: "10.0.0.5", Kind: k, Key: "x", Severity: "high", Status: model.FindingResolved,
				FirstSeen: ora.AddDate(0, 0, -80), LastSeen: ora.AddDate(0, 0, -5), ResolvedAt: tp(ora.AddDate(0, 0, -5)), DueAt: tp(ora.AddDate(0, 0, -50))},
			dto.FindingDTO{ID: uint(101 + 2*i), Host: "10.0.0.5", Kind: k, Key: "y", Severity: "critical", Status: model.FindingOpen,
				FirstSeen: ora.AddDate(0, 0, -30), LastSeen: ora.AddDate(0, 0, -1), DueAt: tp(ora.AddDate(0, 0, -23)), Overdue: true})
	}
	file := apri(t, esegui(t, nuovoExecutor(&sorgenteFinta{finding: fs}), `{"framework":"nis2"}`, nil))
	sla := map[string][]string{}
	for _, r := range leggiCSV(t, file[fileSLA])[1:] {
		sla[r[0]] = r
	}
	// Gli stessi conteggi della fixture senza derivati (TestContenutoDeiCSV).
	if sla["critical"][3] != "1" || sla["high"][4] != "1" || sla["high"][6] != "0.0" {
		t.Fatalf("sla: %v", sla)
	}
}
