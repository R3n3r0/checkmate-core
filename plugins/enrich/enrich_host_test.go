package enrich

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// --- Proprieta' dei finding: la regola di plugins/enrich contro l'host vero.

func nuovoStore(t *testing.T) (*findings.Store, *gorm.DB) {
	t.Helper()
	logger.InitLogger()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "f.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Finding{}, &model.FindingEvent{}, &model.WorkflowRun{}, &model.Workflow{}, &model.Host{}); err != nil {
		t.Fatal(err)
	}
	return findings.NewStore(db), db
}

// arricchitore simula kev-check: passa tutto, alza CVE-A a critical, ed
// emette findings solo con l'ingresso presente e la fonte raggiungibile.
func arricchitore(monte plugincontract.Output, fonteOK bool) (plugincontract.Output, bool) {
	in, _ := LeggiFindings(monte.Data)
	if !in.Presente {
		// La porta d'ingresso non spara: il nodo non parte (SKIPPED).
		return plugincontract.Output{}, false
	}
	var tutti, toccati []plugincontract.Finding
	for _, f := range in.Findings {
		f = Copia(f)
		if f.Key == "CVE-A" {
			Arricchisci(&f, "kev", map[string]any{"dateAdded": "2024-01-01"}, nil, plugincontract.SeverityCritical)
			toccati = append(toccati, f)
		}
		tutti = append(tutti, f)
	}
	d := map[string]any{}
	Emetti(d, in, tutti, toccati, true, fonteOK)
	return plugincontract.Output{Data: d}, true
}

func cve(key string) plugincontract.Finding {
	return plugincontract.Finding{Asset: "10.0.0.5", Kind: "cve", Key: key, Severity: "high", Title: key}
}

func monte(fs ...plugincontract.Finding) plugincontract.Output {
	return plugincontract.Output{Data: map[string]any{"findings": plugincontract.FindingsData(fs)}}
}

func run(t *testing.T, s *findings.Store, id uint, a plugincontract.Output) findings.RunStats {
	t.Helper()
	b, ran := arricchitore(a, id != 3) // il run 3 ha la fonte giu'
	st, err := s.RecordRunNodes(id, 1, model.RunSuccess, []findings.NodeOutput{
		{NodeID: 1, Ran: true, Output: a},
		{NodeID: 2, Ran: ran, Output: b},
	}, []uint{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func stato(t *testing.T, db *gorm.DB, key string) model.Finding {
	t.Helper()
	var f model.Finding
	if err := db.Where("finding_key = ?", key).First(&f).Error; err != nil {
		t.Fatal(err)
	}
	return f
}

func TestProprietaConHost(t *testing.T) {
	s, db := nuovoStore(t)

	// Run 1: CVE-A alzata dall'arricchitore (proprietario il nodo 2), CVE-B
	// passata invariata (resta del nodo 1, eseguito prima).
	run(t, s, 1, monte(cve("CVE-A"), cve("CVE-B")))
	a, b := stato(t, db, "CVE-A"), stato(t, db, "CVE-B")
	if a.NodeID != 2 || a.Severity != "critical" || b.NodeID != 1 || b.Severity != "high" {
		t.Fatalf("run 1: A=%d/%s B=%d/%s", a.NodeID, a.Severity, b.NodeID, b.Severity)
	}
	var ev map[string]any
	json.Unmarshal([]byte(a.Evidence), &ev)
	if ev["kev"] == nil {
		t.Fatal("l'evidence dell'arricchitore va salvata quando alza la gravita'")
	}

	// Run 2: il nodo a monte non ha guardato (host giu': niente findings).
	// L'arricchitore non parte: nulla si risolve.
	if st := run(t, s, 2, plugincontract.Output{Data: map[string]any{"result": "x"}}); st.Resolved != 0 {
		t.Fatalf("run 2: risolti %d", st.Resolved)
	}

	// Run 3: fonte di intel giu'. Nulla si risolve; CVE-A torna alla gravita'
	// del nodo a monte (cambiato), limite documentato.
	st := run(t, s, 3, monte(cve("CVE-A"), cve("CVE-B")))
	if st.Resolved != 0 {
		t.Fatalf("run 3: risolti %d", st.Resolved)
	}
	if a := stato(t, db, "CVE-A"); a.Status != model.FindingOpen {
		t.Fatal("run 3: CVE-A deve restare aperta")
	}

	// Run 4: CVE-A torna critical; poi run 5: il servizio e' corretto, la CVE
	// sparisce a monte e quindi anche dall'arricchitore. Si risolve, anche se
	// il proprietario e' l'arricchitore.
	run(t, s, 4, monte(cve("CVE-A"), cve("CVE-B")))
	if a := stato(t, db, "CVE-A"); a.NodeID != 2 {
		t.Fatal("run 4: CVE-A dell'arricchitore")
	}
	st = run(t, s, 5, monte(cve("CVE-B")))
	if st.Resolved != 1 || stato(t, db, "CVE-A").Status != model.FindingResolved || stato(t, db, "CVE-B").Status != model.FindingOpen {
		t.Fatalf("run 5: %+v", st)
	}
}
