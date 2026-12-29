package findings

import (
	"fmt"
	"testing"
	"time"

	"go-va-continous-scanner/model"
)

func TestBackfillHosts(t *testing.T) {
	_, db := newStore(t)
	now := time.Now().UTC()
	assets := []string{"http://10.0.0.1:8080/", "10.0.0.1", "workflow", "Example.com"}
	n := backfillBatch + 5
	rows := make([]model.Finding, 0, n)
	for i := range n {
		rows = append(rows, model.Finding{
			Fingerprint: fmt.Sprintf("fp%05d", i), WorkflowID: 1, Asset: assets[i%len(assets)],
			Kind: "k", Key: fmt.Sprintf("k%d", i), Severity: "info", Title: "t",
			Status: model.FindingOpen, FirstSeen: now, LastSeen: now,
		})
	}
	if err := db.CreateInBatches(rows, 500).Error; err != nil {
		t.Fatal(err)
	}
	updated, err := BackfillHosts(db)
	if err != nil {
		t.Fatal(err)
	}
	// Le righe con asset "workflow" restano senza host.
	want := 0
	for _, r := range rows {
		if r.Asset != "workflow" {
			want++
		}
	}
	if updated != want {
		t.Fatalf("aggiornate %d, attese %d", updated, want)
	}
	again, err := BackfillHosts(db)
	if err != nil || again != 0 {
		t.Fatalf("seconda passata: %d %v", again, err)
	}
	var got []model.Finding
	db.Where("id IN ?", []int{1, 2, 3, 4}).Order("id").Find(&got)
	for i, want := range []string{"10.0.0.1", "10.0.0.1", "", "example.com"} {
		if got[i].Host != want {
			t.Errorf("riga %d (%s): host %q, atteso %q", i, got[i].Asset, got[i].Host, want)
		}
	}
}
