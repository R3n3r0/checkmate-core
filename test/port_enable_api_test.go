package test

import (
	"bytes"
	"encoding/json"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPortEnableAPI(t *testing.T) {
	router, db := SetupRouter()
	cleanup := func() {
		db.Exec("DELETE FROM port_enables")
	}
	cleanupHost := func() {
		db.Exec("DELETE FROM hosts")
	}
	cleanupService := func() {
		db.Exec("DELETE FROM services")
	}
	cleanup()
	cleanupService()
	cleanupHost()
	host := model.Host{IP: "192.168.1.2", Alias: "test-host"}
	err := db.Create(&host).Error
	if err != nil {
		t.Fail()
	}
	payload := map[string]any{
		"port":    80,
		"host_id": host.ID,
	}
	Service := model.Service{Name: "Apache", Regex: "test-Service"}
	db.Create(&Service)

	// Test POST /api/port-enables - Creazione di un nuovo PortEnable
	t.Run("Create PortEnable", func(t *testing.T) {
		cleanup()

		payloadBytes, _ := json.Marshal(payload)
		req, _ := http.NewRequest("POST", "/api/port-enables/", bytes.NewBuffer(payloadBytes))
		req.Header.Set("Content-Type", "application/json")

		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusCreated, resp.Code)
	})

	// Test GET /api/port-enables/:id - Ottenimento di un PortEnable per ID
	t.Run("Get PortEnable", func(t *testing.T) {
		cleanup()
		PortEnable := model.PortEnable{Port: 90, HostID: host.ID, ServiceID: &Service.ID}
		db.Create(&PortEnable)

		req, _ := http.NewRequest("GET", "/api/port-enables/"+strconv.Itoa(int(PortEnable.ID)), nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		var responsePortEnable dto.PortEnableResponseDTO
		err := json.Unmarshal(resp.Body.Bytes(), &responsePortEnable)
		if err != nil {
			t.Fail()
		}
		assert.Equal(t, PortEnable.Port, responsePortEnable.Port)
		assert.Equal(t, PortEnable.HostID, responsePortEnable.HostId)
		assert.Equal(t, PortEnable.ServiceID, responsePortEnable.ServiceId)
	})

	// Test PUT /api/port-enables/:id - Aggiornamento di un PortEnable per ID
	t.Run("Update PortEnable", func(t *testing.T) {
		cleanup()
		PortEnable := model.PortEnable{Port: 90, HostID: host.ID, ServiceID: &Service.ID}
		db.Create(&PortEnable)

		payload := map[string]any{
			"port": 20,
		}
		payloadBytes, _ := json.Marshal(payload)
		req, _ := http.NewRequest("PUT", "/api/port-enables/"+strconv.Itoa(int(PortEnable.ID)), bytes.NewBuffer(payloadBytes))
		req.Header.Set("Content-Type", "application/json")

		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Verifica dell'aggiornamento nel database
		var updatedPortEnable model.PortEnable
		db.First(&updatedPortEnable, PortEnable.ID)
		assert.Equal(t, 20, updatedPortEnable.Port)
	})

	// Test DELETE /api/port-enables/:id - Cancellazione di un PortEnable per ID
	t.Run("Delete PortEnable", func(t *testing.T) {
		cleanup()
		PortEnable := model.PortEnable{Port: 90, HostID: host.ID, ServiceID: &Service.ID}
		db.Create(&PortEnable)

		req, _ := http.NewRequest("DELETE", "/api/port-enables/"+strconv.Itoa(int(PortEnable.ID)), nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusNoContent, resp.Code)

		// Verifica che l'PortEnable sia stato eliminato
		var deletedPortEnable model.PortEnable
		result := db.First(&deletedPortEnable, PortEnable.ID)
		assert.Error(t, result.Error) // Verifica che l'PortEnable non esista più
	})

	testPortEnableLista(t, router, db, host, Service)

	cleanup()
	cleanupService()
	cleanupHost()
}
