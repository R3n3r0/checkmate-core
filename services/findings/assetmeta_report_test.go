package findings

import (
	"bytes"
	"encoding/csv"
	"reflect"
	"testing"

	"go-va-continous-scanner/model"
)

// La classifica della dashboard mette prima la criticità dell'host, poi la
// gravità: 10.0.0.2 ha un critical ma nessuna criticità, quindi viene dopo
// gli host classificati.
func TestSummaryPerCriticita(t *testing.T) {
	s := conMeta(t)
	sum, err := s.Summary(0)
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, a := range sum.TopAssets {
		order = append(order, a.Asset)
	}
	if want := []string{"10.0.0.1", "web.example.com", "10.0.0.2", ""}; !reflect.DeepEqual(order, want) {
		t.Fatalf("ordine: %v, atteso %v", order, want)
	}
	if a := sum.TopAssets[0]; a.Owner != "team-a" || a.Criticality != "critical" || !reflect.DeepEqual(a.Tags, []string{"dmz", "pci"}) {
		t.Fatalf("metadati: %+v", a)
	}
	if a := sum.TopAssets[2]; a.Tags == nil || a.Owner != "" {
		t.Fatalf("senza metadati: %+v", a)
	}
	// I conteggi non cambiano con il join.
	if sum.TopAssets[0].Open != 2 || sum.TopAssets[0].Endpoints != 2 || sum.TopAssets[0].MaxSeverity != "medium" {
		t.Fatalf("conteggi: %+v", sum.TopAssets[0])
	}
}

func TestCSVEReportConMetadati(t *testing.T) {
	s := conMeta(t)
	var buf bytes.Buffer
	if err := s.WriteCSV(&buf, Filter{Status: model.FindingOpen, Host: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("%v %v", rows, err)
	}
	// Dopo le colonne originali, prima di quelle del triage.
	if got := rows[0][18:22]; !reflect.DeepEqual(got, []string{"host", "owner", "tags", "criticality"}) {
		t.Fatalf("intestazione: %v", got)
	}
	if got := rows[1][18:22]; !reflect.DeepEqual(got, []string{"10.0.0.1", "team-a", "dmz pci", "critical"}) {
		t.Fatalf("riga: %v", got)
	}

	r, err := s.Report(Filter{Status: model.FindingOpen, Tag: "dmz"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Total != 3 || len(r.Assets) != 2 {
		t.Fatalf("report: %+v", r)
	}
	for _, a := range r.Assets {
		if a.Owner == "" || len(a.Tags) == 0 {
			t.Fatalf("host senza metadati nel report: %+v", a)
		}
	}
}
