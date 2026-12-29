package test

import (
	"bytes"
	"encoding/json"
	"go-va-continous-scanner/model"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestServiceAPI(t *testing.T) {
	router, db := SetupRouter()
	cleanup := func() {
		db.Exec("DELETE FROM services")
	}
	// Test POST /api/Services - Creazione di un nuovo Service
	t.Run("Create Service", func(t *testing.T) {
		cleanup()
		payload := map[string]string{
			"name":  "apache",
			"regex": "example-Service",
		}
		payloadBytes, _ := json.Marshal(payload)
		req, _ := http.NewRequest("POST", "/api/services/", bytes.NewBuffer(payloadBytes))
		req.Header.Set("Content-Type", "application/json")

		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusCreated, resp.Code)
	})

	// Test GET /api/Services/:id - Ottenimento di un Service per ID
	t.Run("Get Service", func(t *testing.T) {
		cleanup()
		Service := model.Service{Name: "Apache", Regex: "test-Service"}
		db.Create(&Service)

		req, _ := http.NewRequest("GET", "/api/services/"+strconv.Itoa(int(Service.ID)), nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		var responseService model.Service
		err := json.Unmarshal(resp.Body.Bytes(), &responseService)
		if err != nil {
			t.Fail()
		}
		assert.Equal(t, Service.Name, responseService.Name)
		assert.Equal(t, Service.Regex, responseService.Regex)
	})

	// Test PUT /api/Services/:id - Aggiornamento di un Service per ID
	t.Run("Update Service", func(t *testing.T) {
		cleanup()
		Service := model.Service{Name: "nginx", Regex: "Service-update"}
		db.Create(&Service)

		payload := map[string]string{
			"name":  "updated-Service",
			"Regex": "test",
		}
		payloadBytes, _ := json.Marshal(payload)
		req, _ := http.NewRequest("PUT", "/api/services/"+strconv.Itoa(int(Service.ID)), bytes.NewBuffer(payloadBytes))
		req.Header.Set("Content-Type", "application/json")

		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Verifica dell'aggiornamento nel database
		var updatedService model.Service
		db.First(&updatedService, Service.ID)
		assert.Equal(t, "updated-Service", updatedService.Name)
	})

	// Test DELETE /api/Services/:id - Cancellazione di un Service per ID
	t.Run("Delete Service", func(t *testing.T) {
		cleanup()
		Service := model.Service{Name: "mysql", Regex: "Service-delete"}
		db.Create(&Service)

		req, _ := http.NewRequest("DELETE", "/api/services/"+strconv.Itoa(int(Service.ID)), nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusNoContent, resp.Code)

		// Verifica che l'Service sia stato eliminato
		var deletedService model.Service
		result := db.First(&deletedService, Service.ID)
		assert.Error(t, result.Error) // Verifica che l'Service non esista più
	})

	cleanup()
	Services := []model.Service{
		{Name: "apache", Regex: "Service1"},
		{Name: "nginx", Regex: "Service2"},
		{Name: "mysql", Regex: "Service3"},
		{Name: "apache2", Regex: "apache2"},
	}
	for _, h := range Services {
		db.Create(&h)
	}

	// Test GET /api/Services - Ottenimento di tutti gli Service
	t.Run("Get All Services", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/services", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responseServices []model.Service
		json.Unmarshal(resp.Body.Bytes(), &responseServices)
		assert.Equal(t, len(Services), len(responseServices))
	})

	// Test GET /api/Services con filtro IP - Ottenimento di Service filtrati per IP
	t.Run("Get Services with IP Filter", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/services?name=apache", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responseServices []model.Service
		json.Unmarshal(resp.Body.Bytes(), &responseServices)
		assert.Equal(t, 1, len(responseServices))
		assert.Equal(t, "apache", responseServices[0].Name)
		assert.Equal(t, "Service1", responseServices[0].Regex)
	})

	t.Run("Get Services with search Filter", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/services?search=apache", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responseServices []model.Service
		json.Unmarshal(resp.Body.Bytes(), &responseServices)
		assert.Equal(t, 2, len(responseServices))
	})

	t.Run("Get Services with search Filter", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/services?search=pippo", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responseServices []model.Service
		json.Unmarshal(resp.Body.Bytes(), &responseServices)
		assert.Equal(t, 0, len(responseServices))
	})

	// Test GET /api/Services con paginazione - Ottenimento di Service con limit e offset
	t.Run("Get Services with Pagination", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/services?size=2&page=1", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responseServices []model.Service
		json.Unmarshal(resp.Body.Bytes(), &responseServices)
		assert.Equal(t, 2, len(responseServices)) // Dovrebbe restituire solo due Service
		assert.Equal(t, "apache", responseServices[0].Name)
		assert.Equal(t, "Service1", responseServices[0].Regex)
	})

	cleanup()
}
