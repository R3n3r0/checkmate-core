package test

import (
	"testing"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// regolaVista è una regola come la ritorna l'API.
type regolaVista struct {
	ID            string   `json:"id"`
	DBID          uint     `json:"db_id"`
	Source        string   `json:"source"`
	ReadOnly      bool     `json:"read_only"`
	Name          string   `json:"name"`
	Team          string   `json:"team"`
	ExceptTeams   []string `json:"except_teams"`
	Effects       []string `json:"effects"`
	Origins       []string `json:"origins"`
	Windows       []string `json:"windows"`
	Outside       bool     `json:"outside_windows"`
	IncludeShared bool     `json:"include_shared"`
	Outcome       string   `json:"outcome"`
	Enabled       bool     `json:"enabled"`
	CreatedBy     string   `json:"created_by"`
	UpdatedBy     string   `json:"updated_by"`
}

// senzaRegole toglie le regole del DB a fine test: il database dei test è
// condiviso, e una regola rimasta fermerebbe i nodi degli altri.
func senzaRegole(t *testing.T, db *gorm.DB) {
	t.Helper()
	require.NoError(t, db.Where("1 = 1").Delete(&model.PolicyRule{}).Error)
	t.Cleanup(func() { db.Where("1 = 1").Delete(&model.PolicyRule{}) })
}
