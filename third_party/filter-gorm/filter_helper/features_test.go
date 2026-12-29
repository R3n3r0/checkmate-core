package filter_helper

import (
	"net/url"
	"strings"
	"testing"
)

func TestBindQuery(t *testing.T) {
	values := url.Values{
		"name":         {"alice"},
		"groups":       {"1,2"},
		"created_from": {"2020-01-02"},
		"page":         {"2"},
		"size":         {"5"},
		"sort_order":   {"desc"},
	}

	var f UserFilter
	if err := BindQuery(values, &f); err != nil {
		t.Fatalf("bind: %v", err)
	}

	if f.Name != "alice" { // declared in embedded BaseNameFilter
		t.Errorf("Name = %q, want alice", f.Name)
	}
	if len(f.Groups) != 2 || f.Groups[0] != 1 || f.Groups[1] != 2 {
		t.Errorf("Groups = %v, want [1 2]", f.Groups)
	}
	if f.Page != 2 || f.Size != 5 {
		t.Errorf("Page/Size = %d/%d, want 2/5", f.Page, f.Size)
	}
	if f.SortOrder != "desc" {
		t.Errorf("SortOrder = %q, want desc", f.SortOrder)
	}
	if f.CreatedFrom == nil || f.CreatedFrom.Year() != 2020 {
		t.Errorf("CreatedFrom not parsed: %v", f.CreatedFrom)
	}

	// End to end: the bound filter runs without error.
	_, fs := setupDB(t)
	var users []User
	if err := fs.CreateFilter(f, &User{}).Find(&users).Error; err != nil {
		t.Fatalf("query with bound filter: %v", err)
	}
}

func TestMultiColumnSort(t *testing.T) {
	_, fs := setupDB(t)

	// -active (desc) then -name (desc): alice (active) first, then carol, bob.
	var users []User
	if err := fs.CreateFilter(UserFilter{SortBy: "-active,-name"}, &User{}).Find(&users).Error; err != nil {
		t.Fatalf("query: %v", err)
	}
	got := names(users)
	want := []string{"alice", "carol", "bob"}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("multi-column sort = %v, want %v", got, want)
	}
}

func TestValidate(t *testing.T) {
	_, fs := setupDB(t)

	if err := fs.Validate(UserFilter{}, &User{}); err != nil {
		t.Fatalf("valid filter reported errors: %v", err)
	}

	type BadFilter struct {
		Ghost  string `json:"ghost" filter:"like"`               // column does not exist
		BadTag string `json:"bad" filter:"nope" column:"name"`   // unknown filter tag
		NotRel string `json:"nr" filter:"like" field_filter:"x"` // not a relation
	}
	err := fs.Validate(BadFilter{}, &User{})
	if err == nil {
		t.Fatal("expected validation errors")
	}
	for _, want := range []string{"ghost", "unknown filter tag", "no relation"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("validation error %q missing %q", err.Error(), want)
		}
	}
}
