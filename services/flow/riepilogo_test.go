package flow

import (
	"context"
	"errors"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findings"
)

// trovatiDalRun è la lista dei finding filtrata con run_id.
func trovatiDalRun(t *testing.T, s *Service, runID uint) ([]string, error) {
	t.Helper()
	f := findings.Filter{RunID: runID, Page: 1, Size: 50}
	if err := s.Findings().RisolviRun(&f); err != nil {
		return nil, err
	}
	page, err := s.Findings().List(f)
	if err != nil {
		t.Fatal(err)
	}
	var asset []string
	for _, it := range page.Items {
		asset = append(asset, it.Asset)
	}
	return asset, nil
}

func TestRiepilogoEConfronto(t *testing.T) {
	s, _, db := servizioParametri(t)
	wf := workflowParametrico(t, s)
	ctx := context.Background()
	a, err := s.RunConParametri(ctx, wf.ID, map[string]any{"domain": "a.example"})
	if err != nil {
		t.Fatal(err)
	}
	if a.Summary == nil || a.Summary.Findings != 1 || a.Summary.BySeverity["low"] != 1 || a.Summary.Events["new"] != 1 ||
		a.Summary.Nodes["SUCCESS"] != 1 || a.Summary.AssetsDiscovered == 0 || a.Summary.HostCount != 1 {
		t.Fatalf("riepilogo del run = %+v", a.Summary)
	}
	r, err := s.RiepilogoRun(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || r.Findings[0].Asset != "https://a.example/" || r.Findings[0].NodeID == 0 {
		t.Fatalf("finding del run = %+v", r.Findings)
	}
	runs, _ := s.ListRuns(wf.ID)
	if len(runs) != 1 || runs[0].Summary == nil {
		t.Fatalf("lo storico porta il riepilogo: %+v", runs)
	}

	b, err := s.RunConParametri(ctx, wf.ID, map[string]any{"domain": "b.example"})
	if err != nil {
		t.Fatal(err)
	}
	cmp, err := s.ConfrontaRun(a.ID, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cmp.Added) != 1 || cmp.Added[0].Asset != "https://b.example/" || len(cmp.Removed) != 1 ||
		cmp.Removed[0].Asset != "https://a.example/" || cmp.Unchanged != 0 || len(cmp.Nodes) != 1 ||
		cmp.Nodes[0].BaseFindings != 1 || cmp.Nodes[0].TargetFindings != 1 || cmp.Nodes[0].Name != "Eco" {
		t.Fatalf("confronto = %+v", cmp)
	}
	c2, err := s.RunConParametri(ctx, wf.ID, map[string]any{"domain": "a.example"})
	if err != nil {
		t.Fatal(err)
	}
	if cmp, err = s.ConfrontaRun(a.ID, c2.ID); err != nil || cmp.Unchanged != 1 || len(cmp.Added)+len(cmp.Removed) != 0 {
		t.Fatalf("stesso bersaglio: %+v %v", cmp, err)
	}
	// Il filtro run_id dei finding tiene quelli che il run ha trovato.
	if got, err := trovatiDalRun(t, s, b.ID); err != nil || len(got) != 1 || got[0] != "https://b.example/" {
		t.Fatalf("finding del run b = %v, %v", got, err)
	}
	if _, err := trovatiDalRun(t, s, 9999); !errors.Is(err, findings.ErrInvalidFilter) {
		t.Fatalf("run che non c'è: %v", err)
	}
	var ce *ConfrontoError
	if _, err := s.ConfrontaRun(a.ID, a.ID); !errors.As(err, &ce) {
		t.Fatalf("stesso run: %v", err)
	}

	// Un run di prima dei riepiloghi lo riceve da CompletaRiepiloghi.
	db.Model(&model.WorkflowRun{}).Where("id = ?", b.ID).UpdateColumn("summary", "")
	// Un run appena concluso no: può essere ancora nella raccolta di un'altra istanza.
	if n, _ := s.CompletaRiepiloghi(10); n != 0 {
		t.Fatalf("riepilogo di un run appena concluso: %d", n)
	}
	db.Model(&model.WorkflowRun{}).Where("id = ?", b.ID).UpdateColumn("updated_at", time.Now().Add(-time.Hour))
	if n, err := s.CompletaRiepiloghi(10); err != nil || n != 1 {
		t.Fatalf("riepiloghi completati = %d, %v", n, err)
	}

	// Pulizia: i run vecchi perdono l'output, gli ultimi no.
	vecchio := time.Now().Add(-60 * 24 * time.Hour)
	db.Model(&model.WorkflowRun{}).Where("id IN ?", []uint{a.ID, b.ID}).UpdateColumn("created_at", vecchio)
	db.Model(&model.WorkflowRun{}).Where("id = ?", a.ID).UpdateColumn("summary", "") // run di prima dei riepiloghi
	n, err := s.PotaOutput(Pulizia{Giorni: 30, Ultimi: 2}, time.Now())
	if err != nil || n != 1 {
		t.Fatalf("potati = %d, %v (atteso solo il run a: b è fra gli ultimi 2)", n, err)
	}
	var pot model.WorkflowRun
	db.Preload("NodeRuns").First(&pot, a.ID)
	if !pot.OutputPruned || pot.NodeRuns[0].Output != "" || pot.NodeRuns[0].Status != model.RunSuccess {
		t.Fatalf("run potato = %+v", pot)
	}
	if d := riepilogoSalvato(&pot); d == nil || d.Findings != 1 {
		t.Fatalf("il riepilogo va salvato prima di potare: %+v", d)
	}
	if r, _ := s.RiepilogoRun(a.ID); !r.OutputPruned || len(r.Findings) != 0 || r.Summary.Findings != 1 {
		t.Fatalf("riepilogo di un run potato = %+v", r)
	}
	if _, err := s.ConfrontaRun(a.ID, b.ID); !errors.As(err, &ce) {
		t.Fatalf("un run potato non si confronta: %v", err)
	}
	if _, err := trovatiDalRun(t, s, a.ID); !errors.Is(err, findings.ErrInvalidFilter) {
		t.Fatalf("un run potato non filtra i finding: %v", err)
	}
	// Un RunID che nessuno ha risolto non trova niente.
	if page, _ := s.Findings().List(findings.Filter{RunID: b.ID, Page: 1, Size: 50}); page.Total != 0 {
		t.Fatalf("run_id non risolto: %d finding", page.Total)
	}
	if n, _ := s.PotaOutput(Pulizia{Giorni: 30, Ultimi: 2}, time.Now()); n != 0 {
		t.Fatalf("seconda pulizia: %d", n)
	}
	if n, _ := s.PotaOutput(Pulizia{Giorni: 0}, time.Now()); n != 0 {
		t.Fatal("Giorni 0 spegne la pulizia")
	}
	// Un run potato non si riprende.
	db.Model(&model.WorkflowRun{}).Where("id = ?", a.ID).UpdateColumn("status", model.RunFailed)
	var re *RipresaError
	if _, err := s.Riprendi(ctx, a.ID); !errors.As(err, &re) {
		t.Fatalf("ripresa di un run potato: %v", err)
	}
}
