package test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
)

func TestHostAPI(t *testing.T) {
	router, db := SetupRouter()
	cleanup := func() {
		db.Exec("DELETE FROM hosts")
	}
	// Test POST /api/hosts - Creazione di un nuovo host
	t.Run("Create Host", func(t *testing.T) {
		cleanup()
		payload := map[string]string{
			"ip":    "192.168.1.1",
			"alias": "example-host",
		}
		payloadBytes, _ := json.Marshal(payload)
		req, _ := http.NewRequest("POST", "/api/hosts/", bytes.NewBuffer(payloadBytes))
		req.Header.Set("Content-Type", "application/json")

		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusCreated, resp.Code)
	})

	// Test GET /api/hosts/:id - Ottenimento di un host per ID
	t.Run("Get Host", func(t *testing.T) {
		cleanup()
		host := model.Host{IP: "192.168.1.2", Alias: "test-host"}
		db.Create(&host)

		req, _ := http.NewRequest("GET", "/api/hosts/"+strconv.Itoa(int(host.ID)), nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		var responseHost model.Host
		err := json.Unmarshal(resp.Body.Bytes(), &responseHost)
		if err != nil {
			t.Fail()
		}
		assert.Equal(t, host.IP, responseHost.IP)
		assert.Equal(t, host.Alias, responseHost.Alias)
	})

	// Test PUT /api/hosts/:id - Aggiornamento di un host per ID
	t.Run("Update Host", func(t *testing.T) {
		cleanup()
		host := model.Host{IP: "192.168.1.3", Alias: "host-update"}
		db.Create(&host)

		payload := map[string]string{
			"alias": "updated-host",
		}
		payloadBytes, _ := json.Marshal(payload)
		req, _ := http.NewRequest("PUT", "/api/hosts/"+strconv.Itoa(int(host.ID)), bytes.NewBuffer(payloadBytes))
		req.Header.Set("Content-Type", "application/json")

		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Verifica dell'aggiornamento nel database
		var updatedHost model.Host
		db.First(&updatedHost, host.ID)
		assert.Equal(t, "updated-host", updatedHost.Alias)
	})

	// Test DELETE /api/hosts/:id - Cancellazione di un host per ID
	t.Run("Delete Host", func(t *testing.T) {
		cleanup()
		host := model.Host{IP: "192.168.1.4", Alias: "host-delete"}
		db.Create(&host)

		req, _ := http.NewRequest("DELETE", "/api/hosts/"+strconv.Itoa(int(host.ID)), nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusNoContent, resp.Code)

		// Verifica che l'host sia stato eliminato
		var deletedHost model.Host
		result := db.First(&deletedHost, host.ID)
		assert.Error(t, result.Error) // Verifica che l'host non esista più
	})

	cleanup()
}
