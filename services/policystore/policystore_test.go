package policystore

import (
	"path/filepath"
	"testing"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func dbDiProva(t *testing.T) *gorm.DB {
	t.Helper()
	logger.InitLogger()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "p.db")), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.PolicyRule{}, &model.PolicyTargetMode{}, &model.Setting{}))
	return db
}

func senzaEnv(string) string { return "" }

func vero() *bool  { b := true; return &b }
func falso() *bool { b := false; return &b }

var intrusivo = policy.Richiesta{WorkflowTeam: "web", Effetti: []string{"net:public", "intrusive"}, Origine: policy.OrigineManuale}

var privata = policy.Richiesta{WorkflowTeam: "web", Effetti: []string{"net:public", "net:private"}, Bersagli: []string{"10.0.0.5"}, Origine: policy.OrigineManuale}
