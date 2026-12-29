package test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"gorm.io/gorm"
)

// testPortEnableLista raccoglie i sotto-test di elenco/filtri/paginazione di
// TestPortEnableAPI (file fratello), per tenere ogni file <=200 righe. Lo stato
// condiviso (router, db, host, Service) arriva per parametro: comportamento
// identico a prima.
func testPortEnableLista(t *testing.T, router *gin.Engine, db *gorm.DB, host model.Host, Service model.Service) {
	cleanup := func() { db.Exec("DELETE FROM port_enables") }
	cleanup()
	Service2 := model.Service{Name: "Apache2", Regex: "test-Service2"}
	db.Create(&Service2)
	PortEnables := []model.PortEnable{
		{Port: 80, HostID: host.ID, ServiceID: &Service.ID},
		{Port: 70, HostID: host.ID, ServiceID: &Service2.ID},
		{Port: 90, HostID: host.ID, ServiceID: &Service.ID},
		{Port: 20, HostID: host.ID, ServiceID: &Service2.ID},
	}
	for _, h := range PortEnables {
		db.Create(&h)
	}

	// Test GET /api/PortEnables - Ottenimento di tutti gli PortEnable
	t.Run("Get All PortEnables", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/port-enables", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responsePortEnables []dto.PortEnableResponseDTO
		json.Unmarshal(resp.Body.Bytes(), &responsePortEnables)
		assert.Equal(t, len(PortEnables), len(responsePortEnables))
	})

	// Test GET /api/PortEnables con filtro IP - Ottenimento di PortEnable filtrati per IP
	t.Run("Get PortEnables with IP Filter", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/port-enables?port=80", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta (l'endpoint restituisce PortEnableResponseDTO,
		// con campo JSON host_id: va decodificato nel DTO, non nel model).
		var responsePortEnables []dto.PortEnableResponseDTO
		json.Unmarshal(resp.Body.Bytes(), &responsePortEnables)
		assert.Equal(t, 1, len(responsePortEnables))
		assert.Equal(t, 80, responsePortEnables[0].Port)
		assert.Equal(t, host.ID, responsePortEnables[0].HostId)
	})

	// Test GET /api/PortEnables con filtro Alias - Ottenimento di PortEnable filtrati per Alias
	t.Run("Get PortEnables with Alias Filter", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/port-enables?service_id="+strconv.Itoa(int(Service2.ID)), nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta nel DTO restituito dall'endpoint.
		var responsePortEnables []dto.PortEnableResponseDTO
		json.Unmarshal(resp.Body.Bytes(), &responsePortEnables)
		assert.Equal(t, 2, len(responsePortEnables))
		assert.Equal(t, 70, responsePortEnables[0].Port)
		assert.Equal(t, host.ID, responsePortEnables[0].HostId)
	})

	t.Run("Get PortEnables with search Filter", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/port-enables?search=8", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responsePortEnables []model.PortEnable
		json.Unmarshal(resp.Body.Bytes(), &responsePortEnables)
		assert.Equal(t, 1, len(responsePortEnables))
	})

	t.Run("Get PortEnables with search Filter", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/port-enables?search=120", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta
		var responsePortEnables []model.PortEnable
		json.Unmarshal(resp.Body.Bytes(), &responsePortEnables)
		assert.Equal(t, 0, len(responsePortEnables))
	})

	// Test GET /api/PortEnables con paginazione - Ottenimento di PortEnable con limit e offset
	t.Run("Get PortEnables with Pagination", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "/api/port-enables?size=2&page=1", nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)

		assert.Equal(t, http.StatusOK, resp.Code)

		// Decodifica della risposta nel DTO restituito dall'endpoint.
		var responsePortEnables []dto.PortEnableResponseDTO
		json.Unmarshal(resp.Body.Bytes(), &responsePortEnables)
		assert.Equal(t, 2, len(responsePortEnables)) // Dovrebbe restituire solo due PortEnable
		// Ordinamento di default = chiave primaria (ID) asc: il primo inserito è
		// Port 80 (ID 1), non 70.
		assert.Equal(t, 80, responsePortEnables[0].Port)
		assert.Equal(t, host.ID, responsePortEnables[0].HostId)
	})
}
