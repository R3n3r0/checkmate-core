package findings

import (
	"errors"
	"reflect"
	"testing"
)

func TestTagsJoinSplit(t *testing.T) {
	if got := JoinTags([]string{"dmz", "pci"}); got != ",dmz,pci," {
		t.Fatalf("JoinTags: %q", got)
	}
	if got := JoinTags(nil); got != "" {
		t.Fatalf("JoinTags(nil): %q", got)
	}
	if got := SplitTags(",dmz,pci,"); !reflect.DeepEqual(got, []string{"dmz", "pci"}) {
		t.Fatalf("SplitTags: %v", got)
	}
	if got := SplitTags(""); got == nil || len(got) != 0 {
		t.Fatalf("SplitTags vuoto: %#v", got)
	}
	for in, want := range map[string]string{" DMZ ": "dmz", "env:prod": "env:prod", "a/b_c.d-e": "a/b_c.d-e"} {
		if got, ok := NormalizeTag(in); !ok || got != want {
			t.Errorf("NormalizeTag(%q) = %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "-x", "a,b", "a b", "%", "ä", string(make([]byte, 51))} {
		if _, ok := NormalizeTag(in); ok {
			t.Errorf("NormalizeTag(%q) valido", in)
		}
	}
}

func TestParseFilterMeta(t *testing.T) {
	q := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	f, err := ParseFilter(q(map[string]string{"tag": " DMZ ", "owner": " team-a ", "criticality": "HIGH"}))
	if err != nil || f.Tag != "dmz" || f.Owner != "team-a" || f.Criticality != "high" {
		t.Fatalf("%+v %v", f, err)
	}
	if f, err = ParseFilter(q(map[string]string{"owner": "-", "criticality": "-"})); err != nil || f.Owner != NoValue || f.Criticality != NoValue {
		t.Fatalf("%+v %v", f, err)
	}
	for _, kv := range []map[string]string{{"tag": "a,b"}, {"criticality": "urgente"}} {
		if _, err := ParseFilter(q(kv)); !errors.Is(err, ErrInvalidFilter) {
			t.Errorf("%v: %v", kv, err)
		}
	}
}
