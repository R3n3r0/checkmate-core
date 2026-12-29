package assets

import (
	"errors"
	"reflect"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/services/findings"
)

func TestList(t *testing.T) {
	s, _ := newStore(t)
	for _, r := range []dto.AssetRequest{
		{Host: "a.example.com", Owner: "team-a", Tags: []string{"dmz", "pci"}, Criticality: "low"},
		{Host: "b.example.com", Owner: "team-b", Tags: []string{"dmz"}, Criticality: "critical", Notes: "Server di Pagamento"},
		{Host: "c.example.com", Tags: []string{"lab_1"}},
		{Host: "d.example.com", Tags: []string{"labx1"}, Criticality: "high"},
	} {
		if _, err := s.Create(r, ""); err != nil {
			t.Fatal(err)
		}
	}
	list := func(kv map[string]string) []string {
		t.Helper()
		f, err := ParseFilter(func(k string) string { return kv[k] })
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.List(f)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, it := range p.Items {
			out = append(out, it.Host)
		}
		if int(p.Total) < len(out) {
			t.Fatalf("total %d < %d", p.Total, len(out))
		}
		return out
	}
	cases := []struct {
		q    map[string]string
		want []string
	}{
		{nil, []string{"b.example.com", "d.example.com", "a.example.com", "c.example.com"}},
		{map[string]string{"tag": "dmz"}, []string{"b.example.com", "a.example.com"}},
		{map[string]string{"tag": "lab_1"}, []string{"c.example.com"}},
		{map[string]string{"owner": "team-a"}, []string{"a.example.com"}},
		{map[string]string{"owner": "-"}, []string{"d.example.com", "c.example.com"}},
		{map[string]string{"criticality": "high"}, []string{"b.example.com", "d.example.com"}},
		{map[string]string{"criticality": "-"}, []string{"c.example.com"}},
		{map[string]string{"search": "pagamento"}, []string{"b.example.com"}},
		{map[string]string{"size": "1", "page": "2"}, []string{"d.example.com"}},
	}
	for _, c := range cases {
		if got := list(c.q); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v: %v, atteso %v", c.q, got, c.want)
		}
	}
	if _, err := ParseFilter(func(k string) string { return map[string]string{"criticality": "boh"}[k] }); !errors.Is(err, findings.ErrInvalidFilter) {
		t.Fatalf("filtro non valido: %v", err)
	}
}
