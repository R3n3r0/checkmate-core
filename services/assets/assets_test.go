package assets

import (
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findings"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// newStore apre un database SQLite tutto suo per il test.
func newStore(t *testing.T) (*Store, *gorm.DB) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "a.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AssetMeta{}, &model.Finding{}); err != nil {
		t.Fatal(err)
	}
	return NewStore(db), db
}

func TestValidate(t *testing.T) {
	m, err := Validate(dto.AssetRequest{
		Host: " HTTPS://Web.Example.COM.:8443/login ", Owner: "  Team   Web \t ",
		Tags: []string{"DMZ", " pci ", "dmz", "env:prod"}, Criticality: " High ", Notes: "  riga 1\nriga 2  ",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := model.AssetMeta{Host: "web.example.com", Owner: "Team Web", Tags: ",dmz,pci,env:prod,", Criticality: "high", CriticalityRank: 3, Notes: "riga 1\nriga 2"}
	if !reflect.DeepEqual(m, want) {
		t.Fatalf("%+v", m)
	}
	m, err = Validate(dto.AssetRequest{Host: "10.0.0.7/24"})
	if err != nil || m.Host != "10.0.0.0/24" || m.Tags != "" || m.CriticalityRank != 0 {
		t.Fatalf("rete: %+v %v", m, err)
	}

	tooMany := make([]string, findings.MaxTags+1)
	for i := range tooMany {
		tooMany[i] = "t" + string(rune('a'+i))
	}
	bad := map[string]dto.AssetRequest{
		"host vuoto":            {Host: "  "},
		"non un host":           {Host: "workflow"},
		"cve":                   {Host: "CVE-2024-6387"},
		"spazi":                 {Host: "a b"},
		"owner riservato":       {Host: "h", Owner: "-"},
		"owner con controllo":   {Host: "h", Owner: "a\x1b[31m"},
		"owner bidi":            {Host: "h", Owner: "a‮b"},
		"owner lungo":           {Host: "h", Owner: strings.Repeat("x", MaxOwnerRunes+1)},
		"tag non valido":        {Host: "h", Tags: []string{"a,b"}},
		"troppi tag":            {Host: "h", Tags: tooMany},
		"criticità sconosciuta": {Host: "h", Criticality: "urgente"},
		"note lunghe":           {Host: "h", Notes: strings.Repeat("é", MaxNotesRunes+1)},
		"note con controllo":    {Host: "h", Notes: "a\x00b"},
		"utf8 non valido":       {Host: "h", Owner: "\xff"},
	}
	for name, req := range bad {
		if _, err := Validate(req); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
