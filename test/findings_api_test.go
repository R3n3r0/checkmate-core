package test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/startup"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// scanFinti è un plugin finto che riporta i finding che il test gli dà, o
// fallisce quando glielo si chiede.
type scanFinti struct {
	mu       sync.Mutex
	findings []plugincontract.Finding
	fail     bool
	// scope è Input.NetScope dell'ultima esecuzione.
	scope *plugincontract.NetScope
}

// ultimoScope è Input.NetScope dell'ultima esecuzione.
func (s *scanFinti) ultimoScope() *plugincontract.NetScope {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scope
}

func (s *scanFinti) set(fail bool, fs ...plugincontract.Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail, s.findings = fail, fs
}

func (s *scanFinti) runner() *fakeRunner {
	return &fakeRunner{
		manifest: plugincontract.Manifest{Name: "fd-scan", APIVersion: plugincontract.APIVersion,
			Outputs: []plugincontract.Port{{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings}}},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.scope = in.NetScope
			if s.fail {
				return plugincontract.Output{}, errors.New("scansione interrotta")
			}
			return plugincontract.Output{Data: map[string]any{
				plugincontract.FindingsPort: plugincontract.FindingsData(s.findings),
			}}, nil
		},
	}
}

// setupFindingsRouter costruisce il router completo con un registry che
// contiene il plugin finto.
func setupFindingsRouter(t *testing.T, scan *scanFinti) (*gin.Engine, *gorm.DB, *pluginhost.Registry) {
	t.Helper()
	logger.InitLogger()
	db := apriDB(t)
	registry := pluginhost.NewRegistry()
	_, err := registry.Register(scan.runner())
	require.NoError(t, err)
	router := gin.New()
	init := startup.NewInitServiceImpl(db, router, registry)
	init.InitDb()
	init.InitRoute()
	t.Cleanup(init.Shutdown)
	return router, db, registry
}

func call(router *gin.Engine, method, path string, body any, hdr map[string]string) *httptest.ResponseRecorder {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func fnd(asset, key string, sev plugincontract.Severity, title string) plugincontract.Finding {
	return plugincontract.Finding{Asset: asset, Kind: "open-port", Key: key, Severity: sev, Title: title,
		Port: 22, Protocol: "tcp", Evidence: map[string]any{"banner": "SSH-2.0"}, References: []string{"https://example.org"}}
}

func listFindings(t *testing.T, router *gin.Engine, query string) dto.FindingPage {
	t.Helper()
	w := call(router, http.MethodGet, "/api/findings?"+query, nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var page dto.FindingPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	return page
}
