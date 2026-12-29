package test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
)

func TestHostAPIFilters(t *testing.T) {
	router, db := SetupRouter()
	cleanup := func() {
		db.Exec("DELETE FROM hosts")
	}

	cleanup()
	hosts := []model.Host{
		{IP: "192.168.1.1", Alias: "host1"},
		{IP: "192.168.1.2", Alias: "host2"},
		{IP: "10.0.0.1", Alias: "host3"},
		{IP: "10.0.0.2", Alias: "host4"},
	}
	for _, h := range hosts {
		db.Create(&h)
	}

	// Test GET /api/hosts - Ottenimento di tutti gli host
	t.Run("Get All Hosts", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/hosts", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responseHosts []model.Host
		json.Unmarshal(resp.Body.Bytes(), &responseHosts)
		assert.Equal(t, len(hosts), len(responseHosts))
	})

	// Test GET /api/hosts con filtro IP - Ottenimento di host filtrati per IP
	t.Run("Get Hosts with IP Filter", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/hosts?ip=10.0.0.1", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responseHosts []model.Host
		json.Unmarshal(resp.Body.Bytes(), &responseHosts)
		assert.Equal(t, 1, len(responseHosts))
		assert.Equal(t, "10.0.0.1", responseHosts[0].IP)
		assert.Equal(t, "host3", responseHosts[0].Alias)
	})

	// Test GET /api/hosts con filtro Alias - Ottenimento di host filtrati per Alias
	t.Run("Get Hosts with Alias Filter", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/hosts?alias=host4", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responseHosts []model.Host
		json.Unmarshal(resp.Body.Bytes(), &responseHosts)
		assert.Equal(t, 1, len(responseHosts))
		assert.Equal(t, "10.0.0.2", responseHosts[0].IP)
		assert.Equal(t, "host4", responseHosts[0].Alias)
	})

	t.Run("Get Hosts with search Filter", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/hosts?search=host", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responseHosts []model.Host
		json.Unmarshal(resp.Body.Bytes(), &responseHosts)
		assert.Equal(t, 4, len(responseHosts))
	})

	t.Run("Get Hosts with search Filter", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/hosts?search=10.0", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responseHosts []model.Host
		json.Unmarshal(resp.Body.Bytes(), &responseHosts)
		assert.Equal(t, 2, len(responseHosts))
	})

	t.Run("Get Hosts with search Filter", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/hosts?search=10.10", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responseHosts []model.Host
		json.Unmarshal(resp.Body.Bytes(), &responseHosts)
		assert.Equal(t, 0, len(responseHosts))
	})

	// Test GET /api/hosts con paginazione - Ottenimento di host con limit e offset
	t.Run("Get Hosts with Pagination", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/hosts?size=2&page=1", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responseHosts []model.Host
		json.Unmarshal(resp.Body.Bytes(), &responseHosts)
		assert.Equal(t, 2, len(responseHosts)) // Dovrebbe restituire solo due host
		assert.Equal(t, "192.168.1.1", responseHosts[0].IP)
		assert.Equal(t, "host1", responseHosts[0].Alias)
	})

	cleanup()
}
