package audit

import (
	"path/filepath"
	"testing"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// TestPotatura verifica che l'audit log non cresca oltre maxEvents.
func TestPotatura(t *testing.T) {
	logger.InitLogger()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "a.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AuditEvent{}); err != nil {
		t.Fatal(err)
	}
	s := NewStore(db)
	s.maxEvents = 300
	for i := 0; i < 1000; i++ {
		s.Record(model.AuditEvent{Method: "POST", Path: "/api/x", Status: 401, Role: "anonymous"})
	}
	var n int64
	db.Model(&model.AuditEvent{}).Count(&n)
	// L'ultima potatura è al 1000° evento: ne restano esattamente 300.
	if n != 300 {
		t.Fatalf("eventi rimasti %d, attesi 300", n)
	}
	var oldest model.AuditEvent
	db.Order("id").First(&oldest)
	if oldest.ID != 701 {
		t.Errorf("evento più vecchio %d, atteso 701", oldest.ID)
	}
}
